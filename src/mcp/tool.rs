// ABOUTME: Generic McpTool trait + ToolRegistry, with a per-call ToolContext and capability gating
// ABOUTME: Parameterized over state type S so each project provides its own ServerState
//
// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 dravr.ai

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use bitflags::bitflags;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

use crate::mcp::client_channel::ClientChannel;
use crate::mcp::modern::{meta_keys, ModernClientInfo};
use crate::mcp::schema::{ProgressToken, Tool, ToolResponse};
use crate::mcp::tasks::{CancellationToken, TASKS_EXTENSION_ID};
#[cfg(feature = "schema-validation")]
use crate::mcp::validation::{SchemaCompileError, ToolSchemaValidator};

bitflags! {
    /// Host-agnostic classification flags a tool declares for discovery + gating.
    ///
    /// These are the generic capabilities the registry and transports reason
    /// about (auth/tenant/provider requirements, read vs. write, admin gating).
    /// Domain taxonomy (e.g. fitness "goals"/"recipes" groupings) belongs in the
    /// registry's string categories, not here.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct ToolCapabilities: u16 {
        /// The tool requires an identified caller: a context whose host
        /// [`AuthHook`](crate::mcp::auth::AuthHook) resolved a
        /// [`ToolContext::user_id`]. [`ToolRegistry::execute`] refuses the
        /// call otherwise — a shared key or an anonymous request never
        /// reaches the tool.
        const REQUIRES_AUTH = 0b0000_0001;
        /// The tool requires a resolved tenant: a context carrying both
        /// [`ToolContext::user_id`] and [`ToolContext::tenant_id`].
        /// [`ToolRegistry::execute`] refuses the call otherwise.
        const REQUIRES_TENANT = 0b0000_0010;
        /// The tool requires a connected upstream provider.
        const REQUIRES_PROVIDER = 0b0000_0100;
        /// The tool only reads data (no side effects).
        const READS_DATA = 0b0000_1000;
        /// The tool writes or mutates data.
        const WRITES_DATA = 0b0001_0000;
        /// The tool may only be invoked by an admin caller.
        const ADMIN_ONLY = 0b0010_0000;
        /// Tool reads or writes the caller's OWN profile record — who they
        /// are — rather than the content they have accumulated.
        ///
        /// Separate from [`Self::READS_DATA`] because it is the split every
        /// OAuth resource server scopes on: an integration may legitimately
        /// need an athlete's training history without needing their identity,
        /// or the reverse. Folded together, a grant for one is a grant for
        /// both, and the consent screen cannot say which was asked for.
        const PROFILE = 0b0100_0000;
    }
}

/// `_meta` key of the progress token a client attaches to a request.
const PROGRESS_TOKEN_KEY: &str = "progressToken";

/// The `params._meta` object of the request being served, verbatim, with
/// typed accessors for the keys the specification defines.
///
/// Kept as the object the client sent rather than parsed into fixed fields:
/// `_meta` is open to any key under a reverse-DNS prefix, and a host reading
/// its own extension key reads it here with [`Self::get_as`] instead of
/// reaching back into the raw request. Empty when the request carried no
/// `_meta`, or one that was not an object.
///
/// The capabilities a modern request declares are read from
/// [`ToolContext::client_capabilities`], not from here: they count only on a
/// request that is modern as a whole, a judgment the server makes once.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequestMeta {
    entries: Map<String, Value>,
}

impl RequestMeta {
    /// Wrap a `_meta` object.
    #[must_use]
    pub fn new(entries: Map<String, Value>) -> Self {
        Self { entries }
    }

    /// Read `_meta` off a request's `params`.
    #[must_use]
    pub fn from_params(params: Option<&Value>) -> Self {
        params
            .and_then(|p| p.get("_meta"))
            .and_then(Value::as_object)
            .map_or_else(Self::default, |entries| Self::new(entries.clone()))
    }

    /// The token the client asked progress to be reported under, when it is
    /// a string or an integer as the specification requires.
    #[must_use]
    pub fn progress_token(&self) -> Option<ProgressToken> {
        self.get_as(PROGRESS_TOKEN_KEY).and_then(Result::ok)
    }

    /// The protocol revision a modern request declares
    /// (`io.modelcontextprotocol/protocolVersion`).
    #[must_use]
    pub fn protocol_version(&self) -> Option<&str> {
        self.get(meta_keys::PROTOCOL_VERSION)
            .and_then(Value::as_str)
    }

    /// The client identity a modern request carries
    /// (`io.modelcontextprotocol/clientInfo`), when it is well-formed.
    #[must_use]
    pub fn client_info(&self) -> Option<ModernClientInfo> {
        self.get_as(meta_keys::CLIENT_INFO).and_then(Result::ok)
    }

    /// The minimum log level a modern request asks for
    /// (`io.modelcontextprotocol/logLevel`).
    #[must_use]
    pub fn log_level(&self) -> Option<&str> {
        self.get(meta_keys::LOG_LEVEL).and_then(Value::as_str)
    }

    /// The value under `key`, verbatim.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.entries.get(key)
    }

    /// The value under `key`, read as `T`.
    ///
    /// `None` when the key is absent; `Some(Err(_))` when it is present but is
    /// not a `T`, so a host can tell a client that omitted its extension key
    /// from one that sent it malformed.
    #[must_use]
    pub fn get_as<T: DeserializeOwned>(&self, key: &str) -> Option<Result<T, serde_json::Error>> {
        self.get(key).map(|value| T::deserialize(value))
    }

    /// The whole `_meta` object.
    #[must_use]
    pub const fn entries(&self) -> &Map<String, Value> {
        &self.entries
    }

    /// Whether the request carried no `_meta` keys.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Per-call context threaded into a tool's `execute`.
///
/// Carries the request-scoped identity the host resolved (caller, tenant, how
/// they authenticated, the request id) plus the precomputed admin flag the
/// registry uses to gate `ADMIN_ONLY` tools. All identity fields are optional
/// and host-agnostic (ids as strings) so a server without users/tenants — or a
/// stdio server with no auth — can pass [`ToolContext::default`].
#[derive(Debug, Clone, Default)]
pub struct ToolContext {
    /// Authenticated caller id, if any (host-defined; e.g. a UUID string).
    pub user_id: Option<String>,
    /// Resolved tenant id, if any.
    pub tenant_id: Option<String>,
    /// How the caller authenticated (host-defined label, e.g. `"jwt_bearer"`).
    pub auth_method: Option<String>,
    /// Correlation id for tracing/logging.
    pub request_id: Option<Value>,
    /// Whether the caller holds admin privileges (resolved by the host).
    pub is_admin: bool,
    /// Capabilities the client declared for *this* request, verbatim from
    /// `_meta["io.modelcontextprotocol/clientCapabilities"]` (revision
    /// `2026-07-28`). Kept as raw JSON so a host can inspect any extension key.
    ///
    /// `None` on a legacy request, which declares capabilities once at
    /// `initialize` rather than per call. Capabilities are per-request in the
    /// modern era and a server MUST NOT infer them from an earlier request.
    pub client_capabilities: Option<Value>,
    /// The grant on the credential the host validated, as scope strings.
    ///
    /// Empty when the host does not scope its credentials, which is the
    /// default and the whole behaviour before this field existed — a server
    /// that never populates it enforces nothing and keeps working. A host that
    /// does populate it can refuse a call whose grant does not cover the
    /// tool's declared capabilities, and answer with
    /// [`AuthError::InsufficientScope`](crate::mcp::auth::AuthError::InsufficientScope)
    /// so the client learns which grant to ask for.
    ///
    /// Deliberately `Vec<String>` and not a typed set: the vocabulary is the
    /// host's, and tronc has no business naming an athlete's scopes.
    pub scopes: Vec<String>,
    /// The OAuth `client_id` this call came through, as the host verified it
    /// on the credential: the identifier the authorization server assigned
    /// at registration and checked when it issued the token (RFC 9068 §2.2).
    ///
    /// Never the client's own word for itself. The `clientInfo` a modern
    /// request carries in [`Self::meta`] (see [`RequestMeta::client_info`])
    /// and the HTTP `User-Agent` are both chosen by the caller, so neither
    /// may stand in here: an audit trail that names the client reads this
    /// field, and a value the caller picked is no evidence of who called.
    ///
    /// The engine never sets it; the host's
    /// [`AuthHook`](crate::mcp::auth::AuthHook) does. `None` when the
    /// credential was issued to no registered client (an API key, say) or
    /// the server does not authenticate.
    pub client_id: Option<String>,
    /// Fired when the client cancels this request with
    /// `notifications/cancelled`, or when the request is dropped before it is
    /// answered (its connection closed).
    ///
    /// The engine stops waiting on a cancelled request and drops its future,
    /// which ends a tool at its next `.await`; a tool doing work that outlives
    /// that future — a spawned job, a blocking section — watches this token to
    /// stop it. A transport may install its own token here (one tied to the
    /// connection, say); the engine derives each request's token from it.
    pub cancellation: CancellationToken,
    /// The client's answers to an earlier
    /// [`CallToolOutcome::InputRequired`](crate::mcp::host::CallToolOutcome::InputRequired),
    /// carried by the retried call's `inputResponses` (SEP-2322). `None` on a
    /// first attempt.
    pub input_responses: Option<Map<String, Value>>,
    /// The `requestState` an earlier input-required answer handed the client,
    /// echoed back on its retry. Client-held, so verify anything relied on.
    pub request_state: Option<String>,
    /// The `_meta` of the request being served — its progress token, the
    /// modern per-request keys, and any extension key the client sent.
    ///
    /// Set by the server on every request it dispatches, in both eras.
    pub meta: RequestMeta,
    /// This call's channel to its client: progress, log messages, and the
    /// requests a tool may send it (sampling, elicitation) while it runs.
    ///
    /// The transport connects it and the server binds it to the request, so
    /// a tool only uses it. The default channel — a context built by hand, a
    /// call dispatched in-process — reaches no client: see
    /// [`ClientChannel`] for what each operation then does.
    pub client: ClientChannel,
}

impl ToolContext {
    /// An empty context — no identity, not admin. Equivalent to [`Self::default`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the authenticated caller id.
    #[must_use]
    pub fn with_user(mut self, user_id: impl Into<String>) -> Self {
        self.user_id = Some(user_id.into());
        self
    }

    /// Set the resolved tenant id.
    #[must_use]
    pub fn with_tenant(mut self, tenant_id: impl Into<String>) -> Self {
        self.tenant_id = Some(tenant_id.into());
        self
    }

    /// Set the authentication method label.
    #[must_use]
    pub fn with_auth_method(mut self, auth_method: impl Into<String>) -> Self {
        self.auth_method = Some(auth_method.into());
        self
    }

    /// Set the request correlation id.
    #[must_use]
    pub fn with_request_id(mut self, request_id: Value) -> Self {
        self.request_id = Some(request_id);
        self
    }

    /// Set the OAuth `client_id` the host verified on the credential — see
    /// [`Self::client_id`] for why it is never the request's `clientInfo`.
    #[must_use]
    pub fn with_client_id(mut self, client_id: impl Into<String>) -> Self {
        self.client_id = Some(client_id.into());
        self
    }

    /// Mark whether the caller holds admin privileges.
    #[must_use]
    pub const fn as_admin(mut self, is_admin: bool) -> Self {
        self.is_admin = is_admin;
        self
    }

    /// Install the token this request's cancellation derives from.
    #[must_use]
    pub fn with_cancellation(mut self, cancellation: CancellationToken) -> Self {
        self.cancellation = cancellation;
        self
    }

    /// Record the client capabilities declared on this request.
    #[must_use]
    pub fn with_client_capabilities(mut self, capabilities: Value) -> Self {
        self.client_capabilities = Some(capabilities);
        self
    }

    /// Record the `_meta` of the request being served.
    #[must_use]
    pub fn with_meta(mut self, meta: RequestMeta) -> Self {
        self.meta = meta;
        self
    }

    /// Whether the client declared the named extension on *this* request.
    ///
    /// Reads `capabilities.extensions[<id>]`. A legacy request declares no
    /// per-request capabilities, so this is always `false` for one — which is
    /// correct: the extension exists only in the modern era.
    #[must_use]
    pub fn declares_extension(&self, extension_id: &str) -> bool {
        self.client_capabilities
            .as_ref()
            .and_then(|caps| caps.get("extensions"))
            .and_then(|extensions| extensions.get(extension_id))
            .is_some()
    }

    /// Whether the client declared `io.modelcontextprotocol/tasks`.
    ///
    /// A server MUST NOT answer with a task handle unless this is true.
    #[must_use]
    pub fn supports_tasks(&self) -> bool {
        self.declares_extension(TASKS_EXTENSION_ID)
    }
}

/// What makes `schema` an `outputSchema` the specification does not allow,
/// or `None` when it is one.
///
/// The specification types `Tool.outputSchema` as `{ type: "object",
/// properties?: { [name]: object }, required?: string[] }`, and a client
/// that validates `tools/list` against that type — the reference TypeScript
/// SDK does — rejects the whole listing over one tool that departs from it,
/// losing every tool of the server. So the root `type` must be exactly
/// `"object"`: not a type list such as `["object", "null"]`, and not absent,
/// which is what schemars derives for an `Option` (an `anyOf`), a newtype
/// (a `$ref`), an internally tagged enum (a `oneOf`) or a
/// `serde_json::Value`. Each property's schema must be an object, not the
/// boolean schema `true` schemars derives for an undocumented
/// `serde_json::Value` field; and `required` must list names.
fn output_schema_defect(schema: &Value) -> Option<String> {
    match schema.get("type") {
        Some(Value::String(kind)) if kind == "object" => {}
        Some(kind) => return Some(format!("root type is {kind}, not \"object\"")),
        None => return Some("root has no type".to_owned()),
    }
    if let Some(properties) = schema.get("properties") {
        let Some(properties) = properties.as_object() else {
            return Some(format!("properties is {properties}, not an object"));
        };
        if let Some((name, property)) = properties
            .iter()
            .find(|(_, property)| !property.is_object())
        {
            return Some(format!(
                "property {name} has the schema {property}, not an object (document the field)"
            ));
        }
    }
    schema
        .get("required")
        .filter(|required| {
            !required
                .as_array()
                .is_some_and(|names| names.iter().all(Value::is_string))
        })
        .map(|required| format!("required is {required}, not a list of names"))
}

/// Trait implemented by each MCP tool exposed by a server
///
/// Generic over `S` — the project-specific server state type, shared as
/// `Arc<S>`. `S` is `?Sized`, so a host may parameterize it with an unsized
/// trait object (e.g. a resource façade `dyn HostRuntime`) rather than a
/// concrete struct. The shared state is handed to `execute` immutably; a host
/// that needs interior mutability parameterizes `S` with it (e.g.
/// `S = RwLock<Inner>`, yielding `Arc<RwLock<Inner>>`).
#[async_trait]
pub trait McpTool<S: Send + Sync + ?Sized>: Send + Sync {
    /// Return the tool's MCP definition (name, description, input schema)
    fn definition(&self) -> Tool;

    /// Declare the tool's host-agnostic capabilities (auth/tenant/admin/...).
    ///
    /// Defaults to no capabilities. The registry uses [`ToolCapabilities::ADMIN_ONLY`]
    /// to gate execution; transports may use the rest for discovery filtering.
    fn capabilities(&self) -> ToolCapabilities {
        ToolCapabilities::empty()
    }

    /// The scopes a caller's grant ([`ToolContext::scopes`]) must hold for
    /// [`ToolRegistry::execute`] to run the tool, in the vocabulary of the
    /// authorization server that issues the host's credentials.
    ///
    /// Defaults to none. A tool that names one is refused to every context
    /// whose grant lacks it — including a context with no grant at all.
    fn required_scopes(&self) -> &'static [&'static str] {
        &[]
    }

    /// Execute the tool against the shared server state and per-call context
    async fn execute(&self, state: &Arc<S>, ctx: &ToolContext, arguments: Value) -> ToolResponse;
}

/// Why `ctx` may not run a tool declaring `caps` and `scopes`, or `None` when
/// it may.
///
/// The registry's one gate, so every way a call reaches a registered tool is
/// held to the same rule: an `ADMIN_ONLY` tool needs an admin, a tool
/// requiring a caller or a tenant needs a context the host's auth hook
/// resolved them on, and a tool naming scopes needs a grant holding each.
fn refusal(
    name: &str,
    caps: ToolCapabilities,
    scopes: &[&str],
    ctx: &ToolContext,
) -> Option<String> {
    if caps.contains(ToolCapabilities::ADMIN_ONLY) && !ctx.is_admin {
        return Some(format!("Tool '{name}' requires admin privileges"));
    }
    let identified = ctx.user_id.as_deref().is_some_and(|id| !id.is_empty());
    if caps.intersects(ToolCapabilities::REQUIRES_AUTH | ToolCapabilities::REQUIRES_TENANT)
        && !identified
    {
        return Some(format!(
            "Tool '{name}' requires a verified caller; this request carries no caller identity"
        ));
    }
    let tenanted = ctx.tenant_id.as_deref().is_some_and(|id| !id.is_empty());
    if caps.contains(ToolCapabilities::REQUIRES_TENANT) && !tenanted {
        return Some(format!(
            "Tool '{name}' requires a tenant; this caller's credential names none"
        ));
    }
    scopes
        .iter()
        .find(|scope| !ctx.scopes.iter().any(|granted| granted == *scope))
        .map(|missing| format!("Tool '{name}' requires the '{missing}' scope"))
}

/// Registry mapping tool names to their handler implementations
///
/// Tools are registered at server startup and looked up by name
/// when `tools/call` requests arrive from the MCP client.
///
/// With the `schema-validation` feature, each tool's schemas are compiled
/// when it is registered, and [`Self::execute`] checks a call's arguments
/// against the `inputSchema` and its result against the `outputSchema` (see
/// [`crate::mcp::validation`]).
pub struct ToolRegistry<S: Send + Sync + ?Sized> {
    tools: HashMap<String, Box<dyn McpTool<S>>>,
    categories: HashMap<String, Vec<String>>,
    #[cfg(feature = "schema-validation")]
    validators: HashMap<String, Result<ToolSchemaValidator, SchemaCompileError>>,
}

impl<S: Send + Sync + ?Sized> Default for ToolRegistry<S> {
    fn default() -> Self {
        Self::new()
    }
}

impl<S: Send + Sync + ?Sized> ToolRegistry<S> {
    /// Create an empty registry
    pub fn new() -> Self {
        Self {
            tools: HashMap::new(),
            categories: HashMap::new(),
            #[cfg(feature = "schema-validation")]
            validators: HashMap::new(),
        }
    }

    /// Register a tool handler, keyed by its definition name.
    ///
    /// A tool whose `outputSchema` is not the one the specification allows —
    /// a root whose `type` is not exactly `"object"`, a property whose schema
    /// is not an object, a `required` that is not a list of names — is
    /// refused: it is not registered, and the refusal is logged at ERROR
    /// naming the tool and the defect. A client that validates `tools/list`
    /// rejects the whole listing over such a tool, so every other tool of
    /// the server would be lost with it; refused here, the mistake surfaces
    /// when the server starts instead. schemars derives such a root for a
    /// [`Computation`](crate::mcp::computation::Computation) whose `Output`
    /// is not a struct or a map: wrap a list in
    /// [`Listed`](crate::mcp::schema::Listed), and an `Option`, an enum, a
    /// newtype or a scalar in a struct with named fields.
    pub fn register(&mut self, tool: Box<dyn McpTool<S>>) {
        self.insert(tool);
    }

    /// Register a tool handler and record it under the given category.
    ///
    /// Refuses the same tools [`Self::register`] does; a refused tool is
    /// recorded under no category.
    pub fn register_with_category(&mut self, tool: Box<dyn McpTool<S>>, category: &str) {
        if let Some(name) = self.insert(tool) {
            self.categories
                .entry(category.to_owned())
                .or_default()
                .push(name);
        }
    }

    /// Key `tool` by its definition name — compiling its schemas when
    /// validation is on — and return the name, or refuse it (logged) when
    /// its `outputSchema` is not one the specification allows.
    fn insert(&mut self, tool: Box<dyn McpTool<S>>) -> Option<String> {
        let definition = tool.definition();
        if let Some(defect) = definition
            .output_schema
            .as_ref()
            .and_then(output_schema_defect)
        {
            tracing::error!(
                tool = %definition.name,
                %defect,
                "Tool not registered: its outputSchema {defect}. The specification makes \
                 it an object schema, structuredContent being a JSON object: wrap a list in \
                 schema::Listed, and an Option, an enum or a scalar in a named struct"
            );
            return None;
        }
        #[cfg(feature = "schema-validation")]
        {
            let compiled = ToolSchemaValidator::compile(&definition);
            if let Err(e) = &compiled {
                tracing::error!(tool = %definition.name, error = %e, "Tool schema does not compile; every call to it will be refused");
            }
            self.validators.insert(definition.name.clone(), compiled);
        }
        let name = definition.name;
        self.tools.insert(name.clone(), tool);
        Some(name)
    }

    /// Return the number of registered tools
    pub fn len(&self) -> usize {
        self.tools.len()
    }

    /// Return true if no tools are registered
    pub fn is_empty(&self) -> bool {
        self.tools.is_empty()
    }

    /// List all registered tool definitions for `tools/list` responses
    pub fn list_definitions(&self) -> Vec<Tool> {
        self.tools.values().map(|t| t.definition()).collect()
    }

    /// List tool definitions visible to a non-admin caller (excludes
    /// `ADMIN_ONLY` tools). Pass `is_admin = true` to include everything.
    pub fn list_definitions_for(&self, is_admin: bool) -> Vec<Tool> {
        self.tools
            .values()
            .filter(|t| is_admin || !t.capabilities().contains(ToolCapabilities::ADMIN_ONLY))
            .map(|t| t.definition())
            .collect()
    }

    /// Look up a registered tool's definition.
    pub fn definition_of(&self, name: &str) -> Option<Tool> {
        self.tools.get(name).map(|t| t.definition())
    }

    /// Look up a registered tool's declared capabilities.
    pub fn capabilities_of(&self, name: &str) -> Option<ToolCapabilities> {
        self.tools.get(name).map(|t| t.capabilities())
    }

    /// Names of the categories tools have been registered under.
    pub fn categories(&self) -> Vec<&str> {
        self.categories.keys().map(String::as_str).collect()
    }

    /// Tool names registered under the given category.
    pub fn tools_in_category(&self, category: &str) -> Vec<&str> {
        self.categories
            .get(category)
            .map(|names| names.iter().map(String::as_str).collect())
            .unwrap_or_default()
    }

    /// Dispatch a `tools/call` to the named tool handler
    ///
    /// Before dispatching, refuses with a tool error: an `ADMIN_ONLY` tool to
    /// a non-admin; a `REQUIRES_AUTH` or `REQUIRES_TENANT` tool to a context
    /// with no [`ToolContext::user_id`]; a `REQUIRES_TENANT` tool to one with
    /// no [`ToolContext::tenant_id`]; and a tool naming
    /// [`McpTool::required_scopes`] to a grant missing one. Returns `None`
    /// when no tool is registered under `name`: that is a protocol error in
    /// MCP, not a tool result, so it is the caller's to frame.
    pub async fn execute(
        &self,
        name: &str,
        state: &Arc<S>,
        ctx: &ToolContext,
        arguments: Value,
    ) -> Option<ToolResponse> {
        let tool = self.tools.get(name)?;
        if let Some(reason) = refusal(name, tool.capabilities(), tool.required_scopes(), ctx) {
            return Some(ToolResponse::error(reason));
        }
        #[cfg(feature = "schema-validation")]
        let validator = match self.validators.get(name) {
            Some(Ok(validator)) => validator,
            Some(Err(e)) => return Some(ToolResponse::error(format!("{name}: {e}"))),
            None => return None,
        };
        #[cfg(feature = "schema-validation")]
        if let Err(violations) = validator.check_arguments(&arguments) {
            return Some(ToolResponse::error(format!(
                "{name}: invalid arguments: {violations}"
            )));
        }
        let response = tool.execute(state, ctx, arguments).await;
        #[cfg(feature = "schema-validation")]
        if let Err(violations) = validator.check_result(&response) {
            tracing::error!(tool = %name, %violations, "Tool result does not match its outputSchema");
            return Some(ToolResponse::error(format!(
                "{name}: the result does not match the tool's outputSchema: {violations}"
            )));
        }
        Some(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    struct DummyState {
        counter: i32,
    }

    struct EchoTool;

    #[async_trait]
    impl McpTool<DummyState> for EchoTool {
        fn definition(&self) -> Tool {
            Tool {
                name: "echo".to_owned(),
                description: "Echoes the input".to_owned(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "message": { "type": "string" }
                    }
                }),
                output_schema: None,
                annotations: None,
                execution: None,
                security_schemes: None,
                meta: None,
            }
        }

        fn capabilities(&self) -> ToolCapabilities {
            ToolCapabilities::READS_DATA
        }

        async fn execute(
            &self,
            _state: &Arc<DummyState>,
            _ctx: &ToolContext,
            arguments: Value,
        ) -> ToolResponse {
            let msg = arguments
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("(empty)");
            ToolResponse::text(format!("echo: {msg}"))
        }
    }

    struct CounterTool;

    #[async_trait]
    impl McpTool<DummyState> for CounterTool {
        fn definition(&self) -> Tool {
            Tool {
                name: "counter".to_owned(),
                description: "Returns the counter value".to_owned(),
                input_schema: json!({"type": "object"}),
                output_schema: None,
                annotations: None,
                execution: None,
                security_schemes: None,
                meta: None,
            }
        }

        async fn execute(
            &self,
            state: &Arc<DummyState>,
            _ctx: &ToolContext,
            _arguments: Value,
        ) -> ToolResponse {
            ToolResponse::text(format!("counter: {}", state.counter))
        }
    }

    struct AdminTool;

    #[async_trait]
    impl McpTool<DummyState> for AdminTool {
        fn definition(&self) -> Tool {
            Tool {
                name: "admin_reset".to_owned(),
                description: "Admin-only reset".to_owned(),
                input_schema: json!({"type": "object"}),
                output_schema: None,
                annotations: None,
                execution: None,
                security_schemes: None,
                meta: None,
            }
        }

        fn capabilities(&self) -> ToolCapabilities {
            ToolCapabilities::ADMIN_ONLY | ToolCapabilities::WRITES_DATA
        }

        async fn execute(
            &self,
            _state: &Arc<DummyState>,
            _ctx: &ToolContext,
            _arguments: Value,
        ) -> ToolResponse {
            ToolResponse::text("reset".to_owned())
        }
    }

    fn make_state() -> Arc<DummyState> {
        Arc::new(DummyState { counter: 42 })
    }

    #[test]
    fn empty_registry() {
        let registry = ToolRegistry::<DummyState>::new();
        assert!(registry.is_empty());
        assert_eq!(registry.len(), 0);
        assert!(registry.list_definitions().is_empty());
    }

    #[test]
    fn default_is_empty() {
        let registry = ToolRegistry::<DummyState>::default();
        assert!(registry.is_empty());
    }

    #[test]
    fn register_and_list() {
        let mut registry = ToolRegistry::<DummyState>::new();
        registry.register(Box::new(EchoTool));
        registry.register(Box::new(CounterTool));

        assert_eq!(registry.len(), 2);
        assert!(!registry.is_empty());

        let defs = registry.list_definitions();
        assert_eq!(defs.len(), 2);

        let names: Vec<&str> = defs.iter().map(|d| d.name.as_str()).collect();
        assert!(names.contains(&"echo"));
        assert!(names.contains(&"counter"));
    }

    #[test]
    fn register_replaces_duplicate_name() {
        let mut registry = ToolRegistry::<DummyState>::new();
        registry.register(Box::new(EchoTool));
        registry.register(Box::new(EchoTool));
        assert_eq!(registry.len(), 1);
    }

    #[test]
    fn register_with_category_tracks_membership() {
        let mut registry = ToolRegistry::<DummyState>::new();
        registry.register_with_category(Box::new(EchoTool), "data");
        registry.register_with_category(Box::new(CounterTool), "data");

        assert!(registry.categories().contains(&"data"));
        let mut in_data = registry.tools_in_category("data");
        in_data.sort_unstable();
        assert_eq!(in_data, vec!["counter", "echo"]);
        assert_eq!(registry.tools_in_category("missing"), Vec::<&str>::new());
    }

    #[test]
    fn capabilities_are_reported() {
        let mut registry = ToolRegistry::<DummyState>::new();
        registry.register(Box::new(EchoTool));
        assert_eq!(
            registry.capabilities_of("echo"),
            Some(ToolCapabilities::READS_DATA)
        );
        assert!(registry.capabilities_of("missing").is_none());
    }

    #[test]
    fn admin_only_tools_hidden_from_non_admins() {
        let mut registry = ToolRegistry::<DummyState>::new();
        registry.register(Box::new(EchoTool));
        registry.register(Box::new(AdminTool));

        let user_visible = registry.list_definitions_for(false);
        assert_eq!(user_visible.len(), 1);
        assert_eq!(user_visible[0].name, "echo");

        let admin_visible = registry.list_definitions_for(true);
        assert_eq!(admin_visible.len(), 2);
    }

    #[tokio::test]
    async fn execute_known_tool() {
        let mut registry = ToolRegistry::<DummyState>::new();
        registry.register(Box::new(EchoTool));

        let state = make_state();
        let ctx = ToolContext::new();
        let result = registry
            .execute("echo", &state, &ctx, json!({"message": "hello"}))
            .await
            .expect("registered tool"); // Safe: test assertion
        assert!(!result.is_error);
        assert_eq!(result.content[0].as_text(), Some("echo: hello"));
    }

    #[tokio::test]
    async fn execute_reads_state() {
        let mut registry = ToolRegistry::<DummyState>::new();
        registry.register(Box::new(CounterTool));

        let state = make_state();
        let ctx = ToolContext::new();
        let result = registry
            .execute("counter", &state, &ctx, json!({}))
            .await
            .expect("registered tool"); // Safe: test assertion
        assert_eq!(result.content[0].as_text(), Some("counter: 42"));
    }

    #[tokio::test]
    async fn execute_unknown_tool_is_no_result() {
        let mut registry = ToolRegistry::<DummyState>::new();
        registry.register(Box::new(EchoTool));
        let state = make_state();
        let ctx = ToolContext::new();
        let result = registry
            .execute("nonexistent", &state, &ctx, json!({}))
            .await;
        assert!(
            result.is_none(),
            "an unknown tool is a protocol error for the caller to frame, not a tool result"
        );
    }

    #[tokio::test]
    async fn admin_only_tool_rejects_non_admin() {
        let mut registry = ToolRegistry::<DummyState>::new();
        registry.register(Box::new(AdminTool));
        let state = make_state();

        let non_admin = ToolContext::new();
        let denied = registry
            .execute("admin_reset", &state, &non_admin, json!({}))
            .await
            .expect("registered tool"); // Safe: test assertion
        assert!(denied.is_error);
        assert!(denied.content[0]
            .as_text()
            .expect("text") // Safe: test assertion
            .contains("admin"));

        let admin = ToolContext::new().as_admin(true);
        let allowed = registry
            .execute("admin_reset", &state, &admin, json!({}))
            .await
            .expect("registered tool"); // Safe: test assertion
        assert!(!allowed.is_error);
        assert_eq!(allowed.content[0].as_text(), Some("reset"));
    }

    /// A tool over one caller's rows in one tenant: it answers with the
    /// identity it read off its context, never off its arguments.
    struct TenantRowsTool;

    #[async_trait]
    impl McpTool<DummyState> for TenantRowsTool {
        fn definition(&self) -> Tool {
            Tool {
                name: "my_rows".to_owned(),
                description: "The caller's rows".to_owned(),
                input_schema: json!({"type": "object"}),
                output_schema: None,
                annotations: None,
                execution: None,
                security_schemes: None,
                meta: None,
            }
        }

        fn capabilities(&self) -> ToolCapabilities {
            ToolCapabilities::REQUIRES_AUTH
                | ToolCapabilities::REQUIRES_TENANT
                | ToolCapabilities::READS_DATA
        }

        fn required_scopes(&self) -> &'static [&'static str] {
            &["rows:read"]
        }

        async fn execute(
            &self,
            _state: &Arc<DummyState>,
            ctx: &ToolContext,
            _arguments: Value,
        ) -> ToolResponse {
            ToolResponse::text(format!(
                "{}@{}",
                ctx.user_id.as_deref().unwrap_or_default(),
                ctx.tenant_id.as_deref().unwrap_or_default()
            ))
        }
    }

    async fn call_rows(ctx: &ToolContext) -> ToolResponse {
        let mut registry = ToolRegistry::<DummyState>::new();
        registry.register(Box::new(TenantRowsTool));
        registry
            .execute("my_rows", &make_state(), ctx, json!({}))
            .await
            .expect("registered tool") // Safe: test assertion
    }

    fn refusal_text(response: &ToolResponse) -> String {
        assert!(response.is_error, "expected a refusal");
        response.content[0]
            .as_text()
            .expect("text") // Safe: test assertion
            .to_owned()
    }

    fn granted(ctx: ToolContext, scopes: &[&str]) -> ToolContext {
        let mut ctx = ctx;
        ctx.scopes = scopes.iter().map(|s| (*s).to_owned()).collect();
        ctx
    }

    #[tokio::test]
    async fn a_tool_requiring_a_caller_is_refused_without_one() {
        // A shared-key or anonymous context: no user, whatever else it says.
        let keyholder = granted(
            ToolContext::new()
                .with_auth_method("api_key")
                .with_tenant("tenant-a"),
            &["rows:read"],
        );
        assert!(refusal_text(&call_rows(&keyholder).await).contains("verified caller"));

        let empty_user = granted(
            ToolContext::new().with_user("").with_tenant("tenant-a"),
            &["rows:read"],
        );
        assert!(refusal_text(&call_rows(&empty_user).await).contains("verified caller"));
    }

    #[tokio::test]
    async fn a_tenant_tool_is_refused_to_a_caller_with_no_tenant() {
        let caller = granted(ToolContext::new().with_user("user-1"), &["rows:read"]);
        assert!(refusal_text(&call_rows(&caller).await).contains("requires a tenant"));
    }

    #[tokio::test]
    async fn a_tool_naming_a_scope_is_refused_to_a_grant_without_it() {
        let narrow = granted(
            ToolContext::new()
                .with_user("user-1")
                .with_tenant("tenant-a"),
            &["rows:write"],
        );
        assert_eq!(
            refusal_text(&call_rows(&narrow).await),
            "Tool 'my_rows' requires the 'rows:read' scope"
        );
        let ungranted = ToolContext::new()
            .with_user("user-1")
            .with_tenant("tenant-a");
        assert!(refusal_text(&call_rows(&ungranted).await).contains("'rows:read' scope"));
    }

    #[tokio::test]
    async fn an_identified_tenant_caller_with_the_grant_reaches_the_tool() {
        let caller = granted(
            ToolContext::new()
                .with_user("user-1")
                .with_tenant("tenant-a"),
            &["rows:write", "rows:read"],
        );
        let answered = call_rows(&caller).await;
        assert!(!answered.is_error);
        assert_eq!(answered.content[0].as_text(), Some("user-1@tenant-a"));
    }

    /// A tool declaring `output_schema`, for the registration check.
    struct Shaped(Value);

    #[async_trait]
    impl McpTool<DummyState> for Shaped {
        fn definition(&self) -> Tool {
            Tool {
                name: "shaped".to_owned(),
                description: "Declares the given outputSchema".to_owned(),
                input_schema: json!({"type": "object"}),
                output_schema: Some(self.0.clone()),
                annotations: None,
                execution: None,
                security_schemes: None,
                meta: None,
            }
        }

        async fn execute(
            &self,
            _state: &Arc<DummyState>,
            _ctx: &ToolContext,
            _arguments: Value,
        ) -> ToolResponse {
            ToolResponse::text("shaped".to_owned())
        }
    }

    #[test]
    fn a_tool_whose_output_schema_is_not_an_object_schema_is_not_registered() {
        for schema in [
            json!({"type": "array", "items": {"type": "number"}}),
            json!({"type": "string"}),
            json!({"type": ["array", "null"]}),
            json!({"type": ["object", "null"]}),
            json!({"$ref": "#/$defs/Row"}),
            json!({"anyOf": [{"$ref": "#/$defs/Row"}, {"type": "null"}]}),
            json!({"oneOf": [{"type": "object"}, {"type": "object"}]}),
            json!({"title": "AnyValue"}),
            json!(true),
            json!({"type": "object", "properties": {"raw": true}}),
            json!({"type": "object", "properties": ["raw"]}),
            json!({"type": "object", "required": "raw"}),
            json!({"type": "object", "required": [1]}),
        ] {
            assert!(output_schema_defect(&schema).is_some(), "{schema}");
            let mut registry = ToolRegistry::<DummyState>::new();
            registry.register_with_category(Box::new(Shaped(schema.clone())), "data");
            assert!(registry.is_empty(), "{schema} is refused");
            assert_eq!(registry.tools_in_category("data"), Vec::<&str>::new());
        }
    }

    #[test]
    fn a_tool_whose_output_schema_is_an_object_schema_is_registered() {
        for schema in [
            json!({"type": "object"}),
            json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {"raw": {"description": "The payload"}, "rows": {"$ref": "#/$defs/Row"}},
                "required": ["raw"],
                "$defs": {"Row": {"anyOf": [{"type": "object"}, {"type": "null"}]}},
            }),
            json!({"type": "object", "additionalProperties": {"type": "number"}}),
        ] {
            let mut registry = ToolRegistry::<DummyState>::new();
            registry.register(Box::new(Shaped(schema.clone())));
            assert_eq!(registry.len(), 1, "{schema} is registered");
        }
    }

    #[test]
    fn client_id_is_set_by_the_host_and_never_read_from_client_info() {
        assert_eq!(ToolContext::new().client_id, None);

        let verified = ToolContext::new().with_client_id("mcp_client_registered");
        assert_eq!(verified.client_id.as_deref(), Some("mcp_client_registered"));

        // A request's self-asserted identity lands in `meta`, and stays there.
        let meta = RequestMeta::from_params(Some(&json!({
            "_meta": {
                "io.modelcontextprotocol/clientInfo": { "name": "spoofed", "version": "1" }
            }
        })));
        let ctx = ToolContext::new().with_meta(meta);
        assert_eq!(
            ctx.meta.client_info().map(|info| info.name),
            Some("spoofed".to_owned())
        );
        assert_eq!(ctx.client_id, None);
    }

    #[test]
    fn tool_definitions_have_required_fields() {
        let tool = EchoTool;
        let def = tool.definition();
        assert_ne!(def.name, "");
        assert_ne!(def.description, "");
        assert!(def.input_schema.is_object());
    }
}
