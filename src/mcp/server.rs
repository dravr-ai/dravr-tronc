// ABOUTME: Generic MCP server that routes JSON-RPC requests to protocol handlers and tools
// ABOUTME: Implements initialize, tools/list, tools/call, and ping — parameterized over state S
//
// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 dravr.ai

use std::collections::HashMap;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;
use serde_json::Value;
use tokio::sync::mpsc;
use tracing::debug;

use crate::error::{
    HEADER_MISMATCH, INTERNAL_ERROR, INVALID_PARAMS, INVALID_REQUEST, METHOD_NOT_FOUND,
    MISSING_REQUIRED_CLIENT_CAPABILITY, UNSUPPORTED_PROTOCOL_VERSION,
};
use crate::mcp::auth::{AuthError, AuthHook};
use crate::mcp::cancellation::{cancelled_request_id, InFlightRequests, NOTIFICATIONS_CANCELLED};
use crate::mcp::client_channel::{
    CallerKey, ClientConnection, PendingRequests, DEFAULT_CLIENT_REQUEST_TIMEOUT,
};
use crate::mcp::host::{CallToolOutcome, MethodHandler, ToolDispatcher};
use crate::mcp::logging::{LogLevel, LOGGING_SET_LEVEL};
use crate::mcp::modern::{
    frame_cacheable_result, DiscoverResult, ModernMeta, ModernRequestMeta,
    PROTOCOL_VERSION_2026_07_28, PROTOCOL_VERSION_HEADER, REMOVED_METHODS,
};
use crate::mcp::observe::{observe, Observer, PayloadCapturePolicy};
use crate::mcp::pagination::{cursor_param, paginate};
use crate::mcp::protocol::{
    JsonRpcMessage, JsonRpcRequest, JsonRpcResponse, JSONRPC_VERSION, PROTOCOL_VERSION,
};
use crate::mcp::resource_metadata::{ProtectedResourceMetadata, ResourceMetadataSource};
use crate::mcp::schema::{
    InitializeRequest, InitializeResponse, ServerCapabilities, ServerInfo, Tool, ToolCall,
    ToolResponse,
};
use crate::mcp::session::{Session, SessionLimits, SessionStore};
use crate::mcp::tasks::{
    method_names as task_methods, CreateTaskResult, GetTaskResult, TaskAck, TaskError, TaskId,
    TaskManager, TaskOwner, TASKS_EXTENSION_ID,
};
use crate::mcp::tool::{RequestMeta, ToolContext, ToolRegistry};
use crate::mcp::transport::mirror::{carries_param_header, check_param_headers};

/// The protocol revisions a default [`McpServer`] advertises, in preference
/// order: the modern stateless era first, then the current legacy revision.
fn default_supported_versions() -> Vec<String> {
    vec![
        PROTOCOL_VERSION_2026_07_28.to_owned(),
        PROTOCOL_VERSION.to_owned(),
    ]
}

/// Earlier `initialize`-era revisions the current one serves unchanged.
///
/// 2025-06-18 introduced the `MCP-Protocol-Version` header, and 2025-03-26 is
/// the revision a server reads a request without one as. Accepted on that
/// header, never negotiated: `initialize` still answers [`PROTOCOL_VERSION`].
pub const EARLIER_LEGACY_REVISIONS: [&str; 2] = ["2025-06-18", "2025-03-26"];

/// The largest request body the HTTP transport reads by default: 4 MiB.
///
/// A JSON-RPC request is a method name and its arguments; this leaves room
/// for a tool taking a sizeable document inline while refusing a body sent to
/// exhaust memory. It used to be axum's implicit 2 MB, which nothing in the
/// crate stated, so a host could neither see nor change it.
pub const DEFAULT_MAX_REQUEST_BYTES: usize = 4 * 1024 * 1024;

/// An idle time-to-live for [`McpServer::with_http_sessions`].
///
/// Long enough for a person to read an answer and type the next question
/// without their client being told its session is gone; short enough that an
/// abandoned client's state does not accumulate.
pub const DEFAULT_SESSION_TTL: Duration = Duration::from_mins(30);

/// The most HTTP sessions a server holds at once unless
/// [`McpServer::with_http_session_limits`] says otherwise.
///
/// A session holds a few hundred bytes, so this bounds the store at a few
/// megabytes while leaving room for ten thousand clients between requests.
pub const DEFAULT_MAX_HTTP_SESSIONS: NonZeroUsize = match NonZeroUsize::new(10_000) {
    Some(limit) => limit,
    None => NonZeroUsize::MIN,
};

/// The most HTTP sessions one caller identity holds at once unless
/// [`McpServer::with_http_session_limits`] says otherwise.
///
/// Every client the auth hook cannot tell apart is one caller — on a server
/// without one, every client — so this is also how many anonymous clients
/// keep a session between requests before the least recently used gives way.
pub const DEFAULT_MAX_HTTP_SESSIONS_PER_CALLER: NonZeroUsize = match NonZeroUsize::new(1_000) {
    Some(limit) => limit,
    None => NonZeroUsize::MIN,
};

/// Source of the natural-language instructions a server advertises in
/// `initialize` and `server/discover`.
///
/// Resolved per handshake rather than captured when the server is built, so a
/// host whose instruction text lives in a hot-reloading catalogue serves the
/// current revision to every client that connects, instead of the revision
/// that happened to be loaded at process start. A host with fixed text passes
/// it to [`McpServer::with_instructions`] and never implements this.
///
/// `instructions` is per-session either way: MCP hands it to a client once,
/// during the handshake, so a resolved edit reaches an already-connected
/// client on its next `initialize`, not mid-session.
pub trait InstructionsSource: Send + Sync {
    /// The instructions to advertise right now, or `None` to advertise none.
    fn instructions(&self) -> Option<String>;
}

/// Fixed instructions, resolved by cloning the same text into every handshake.
impl InstructionsSource for String {
    fn instructions(&self) -> Option<String> {
        Some(self.clone())
    }
}

/// MCP server that dispatches JSON-RPC requests to the appropriate handler
///
/// Generic over `S` — the project-specific server state type, shared as
/// `Arc<S>`. `S` is `?Sized`, so a host may parameterize it with a resource
/// façade trait object (`dyn HostRuntime`); a host needing interior mutability
/// parameterizes `S` with it (e.g. `RwLock<Inner>`).
/// Owns the shared state and tool registry. Transport layers feed parsed
/// requests into `handle_request` and send the returned responses.
pub struct McpServer<S: Send + Sync + ?Sized> {
    name: String,
    version: String,
    state: Arc<S>,
    tools: ToolRegistry<S>,
    capabilities: ServerCapabilities,
    instructions: Option<Arc<dyn InstructionsSource>>,
    supported_versions: Vec<String>,
    auth_hook: Option<Arc<dyn AuthHook<S>>>,
    allowed_origins: Vec<String>,
    accepts_dpop_scheme: bool,
    allowed_hosts: Option<Vec<String>>,
    max_request_bytes: usize,
    list_page_size: Option<NonZeroUsize>,
    resource_metadata: Option<Arc<dyn ResourceMetadataSource>>,
    tool_dispatcher: Option<Arc<dyn ToolDispatcher<S>>>,
    method_handler: Option<Arc<dyn MethodHandler<S>>>,
    task_manager: Option<Arc<TaskManager>>,
    in_flight: InFlightRequests,
    observer: Option<Arc<dyn Observer>>,
    payload_capture: PayloadCapturePolicy,
    /// Server requests sent over HTTP awaiting the client's answering `POST`.
    pending: Arc<PendingRequests>,
    sessions: Option<Arc<SessionStore>>,
    session_limits: SessionLimits,
    client_request_timeout: Duration,
}

impl<S: Send + Sync + ?Sized + 'static> McpServer<S> {
    /// Create a server with the given name, version, tool registry, and shared state
    ///
    /// Defaults to advertising tool support only, no instructions, and the
    /// modern + current legacy protocol revisions. Use the `with_*` builders to
    /// override the advertised capabilities, instructions, or supported versions.
    pub fn new(
        name: impl Into<String>,
        version: impl Into<String>,
        tools: ToolRegistry<S>,
        state: Arc<S>,
    ) -> Self {
        Self {
            name: name.into(),
            version: version.into(),
            state,
            tools,
            capabilities: ServerCapabilities::tools_only(),
            instructions: None,
            supported_versions: default_supported_versions(),
            auth_hook: None,
            allowed_origins: Vec::new(),
            accepts_dpop_scheme: false,
            allowed_hosts: None,
            max_request_bytes: DEFAULT_MAX_REQUEST_BYTES,
            list_page_size: None,
            resource_metadata: None,
            tool_dispatcher: None,
            method_handler: None,
            task_manager: None,
            in_flight: InFlightRequests::default(),
            observer: None,
            payload_capture: PayloadCapturePolicy::disabled(),
            pending: Arc::new(PendingRequests::new()),
            sessions: None,
            session_limits: SessionLimits {
                total: DEFAULT_MAX_HTTP_SESSIONS,
                per_caller: DEFAULT_MAX_HTTP_SESSIONS_PER_CALLER,
            },
            client_request_timeout: DEFAULT_CLIENT_REQUEST_TIMEOUT,
        }
    }

    /// Override the capabilities advertised in `initialize` and `server/discover`.
    #[must_use]
    pub fn with_capabilities(mut self, capabilities: ServerCapabilities) -> Self {
        self.capabilities = capabilities;
        self
    }

    /// Set fixed natural-language instructions advertised to clients.
    ///
    /// The text is resolved through [`InstructionsSource`] like any other, so
    /// a host that later needs live text moves to
    /// [`Self::with_instructions_source`] without the response path changing.
    #[must_use]
    pub fn with_instructions(mut self, instructions: impl Into<String>) -> Self {
        self.instructions = Some(Arc::new(instructions.into()));
        self
    }

    /// Set the source resolved for each handshake to obtain the advertised
    /// instructions.
    ///
    /// For a host whose instruction text can change while the process runs —
    /// one serving it from a catalogue that hot-reloads. [`Self::with_instructions`]
    /// is the fixed-text case.
    #[must_use]
    pub fn with_instructions_source(mut self, source: Arc<dyn InstructionsSource>) -> Self {
        self.instructions = Some(source);
        self
    }

    /// Override the protocol revisions the server advertises and accepts, in
    /// preference order.
    #[must_use]
    pub fn with_supported_versions(mut self, versions: Vec<String>) -> Self {
        self.supported_versions = versions;
        self
    }

    /// Install a host authentication hook for the HTTP transport. With a hook,
    /// the transport authenticates every request (rejecting with 401/403); with
    /// none, every request runs as the default anonymous context.
    #[must_use]
    pub fn with_auth_hook(mut self, auth_hook: Arc<dyn AuthHook<S>>) -> Self {
        self.auth_hook = Some(auth_hook);
        self
    }

    /// Whether a host authentication hook is installed — whether anything
    /// authenticates requests reaching this server over HTTP.
    ///
    /// [`serve`](crate::mcp::transport::http::serve) reads it to refuse a
    /// reachable bind with no hook, and a binary that assembles its own router
    /// passes it to
    /// [`resolve_startup_auth`](crate::server::auth::resolve_startup_auth) as
    /// its `gated` argument when the hook is its only gate.
    #[must_use]
    pub fn has_auth_hook(&self) -> bool {
        self.auth_hook.is_some()
    }

    /// Set the `Origin`s the HTTP transport accepts, matched exactly.
    ///
    /// A request whose `Origin` header is present and not accepted is refused
    /// with 403, and one without the header (a non-browser client) is always
    /// accepted. An empty list (the default) accepts only loopback origins —
    /// `http(s)://localhost`, `127.0.0.0/8` and `[::1]`, on any port — which is
    /// the DNS-rebinding protection MCP requires of every server (2025-06-18
    /// basic/transports §Security Warning). A list containing `"*"` accepts
    /// every origin and is the explicit opt-out.
    #[must_use]
    pub fn with_allowed_origins(mut self, origins: Vec<String>) -> Self {
        self.allowed_origins = origins;
        self
    }

    /// The `Origin` allowlist the HTTP transport enforces.
    pub fn allowed_origins(&self) -> &[String] {
        &self.allowed_origins
    }

    /// Accept `Authorization: DPoP <token>` (RFC 9449 §7.1) beside `Bearer`.
    ///
    /// Off by default, so a host that never verifies `DPoP` proofs never sees a
    /// DPoP-scheme token as a credential. With it on, the HTTP transport puts
    /// a DPoP-scheme token in [`JsonRpcRequest::auth_token`] exactly as it
    /// does a bearer one, and tells the hook which scheme carried it in
    /// `metadata` ([`AUTHORIZATION_SCHEME_METADATA`]), with the request's
    /// method ([`HTTP_METHOD_METADATA`]) and its count of `DPoP` headers
    /// ([`DPOP_PROOFS_METADATA`]). The proof itself is a forwarded header
    /// (`dpop`); the hook verifies it, for instance with `dravr_tronc::dpop`.
    ///
    /// [`JsonRpcRequest::auth_token`]: crate::mcp::protocol::JsonRpcRequest::auth_token
    /// [`AUTHORIZATION_SCHEME_METADATA`]: crate::mcp::auth::AUTHORIZATION_SCHEME_METADATA
    /// [`HTTP_METHOD_METADATA`]: crate::mcp::auth::HTTP_METHOD_METADATA
    /// [`DPOP_PROOFS_METADATA`]: crate::mcp::auth::DPOP_PROOFS_METADATA
    #[must_use]
    pub const fn with_dpop_scheme(mut self) -> Self {
        self.accepts_dpop_scheme = true;
        self
    }

    /// Whether the HTTP transport accepts a DPoP-scheme token
    /// ([`Self::with_dpop_scheme`]).
    pub const fn accepts_dpop_scheme(&self) -> bool {
        self.accepts_dpop_scheme
    }

    /// Set the `Host` authorities the HTTP transport accepts besides loopback.
    ///
    /// With a list, `POST /mcp` refuses with 403 a request whose `Host` (or
    /// HTTP/2 `:authority`) is neither loopback nor listed, a repeated `Host`,
    /// and one with none; an entry `host` admits that host on any port and
    /// `host:port` only that pair (an IPv6 literal bracketed), matched
    /// case-insensitively. This is the server-side half of DNS-rebinding
    /// protection: a page that rebinds its own name to 127.0.0.1 reaches a
    /// local server with that name in `Host`, and need not send `Origin`.
    ///
    /// With none (the default) [`mcp_router`](crate::mcp::transport::http::mcp_router)
    /// checks no `Host` — a host serving a public name behind its own router
    /// answers to whatever name its proxy forwards — while
    /// [`serve`](crate::mcp::transport::http::serve) bound to loopback serves a
    /// loopback `Host` only. An empty list is loopback-only everywhere.
    #[must_use]
    pub fn with_allowed_hosts(mut self, hosts: Vec<String>) -> Self {
        self.allowed_hosts = Some(hosts);
        self
    }

    /// The `Host` allowlist the HTTP transport enforces, `None` when the host
    /// named none.
    pub fn allowed_hosts(&self) -> Option<&[String]> {
        self.allowed_hosts.as_deref()
    }

    /// Set the largest request body, in bytes, the HTTP transport reads
    /// ([`DEFAULT_MAX_REQUEST_BYTES`] unless set). A larger one is refused
    /// with 413 before it is buffered whole.
    #[must_use]
    pub fn with_max_request_bytes(mut self, bytes: usize) -> Self {
        self.max_request_bytes = bytes;
        self
    }

    /// The largest request body the HTTP transport reads.
    #[must_use]
    pub fn max_request_bytes(&self) -> usize {
        self.max_request_bytes
    }

    /// Publish the server's RFC 9728 protected-resource metadata.
    ///
    /// [`mcp_router`](crate::mcp::transport::http::mcp_router) then serves it
    /// on `GET` at the well-known path its resource identifier derives
    /// ([`ProtectedResourceMetadata::metadata_path`]) — and at the bare
    /// `/.well-known/oauth-protected-resource` an MCP client falls back to —
    /// so the host no longer mounts the route itself. The host's
    /// [`AuthHook`] still writes the 401 challenge; it builds one pointing
    /// here with [`ProtectedResourceMetadata::challenge`].
    #[must_use]
    pub fn with_protected_resource_metadata(self, metadata: ProtectedResourceMetadata) -> Self {
        self.with_protected_resource_metadata_source(Arc::new(metadata))
    }

    /// Publish RFC 9728 protected-resource metadata chosen per request.
    ///
    /// The router answers `GET` at every one of the source's
    /// [`metadata_paths`](ResourceMetadataSource::metadata_paths) with the
    /// document [`metadata_for`](ResourceMetadataSource::metadata_for) picks:
    /// a [`ProtectedResourceMetadataSet`](crate::mcp::resource_metadata::ProtectedResourceMetadataSet)
    /// for a server known by several origins, or a closure of the host's own.
    /// A host that mounts the well-known route itself must not also set one,
    /// or merging the two routers panics on the overlapping route.
    #[must_use]
    pub fn with_protected_resource_metadata_source(
        mut self,
        source: impl ResourceMetadataSource + 'static,
    ) -> Self {
        self.resource_metadata = Some(Arc::new(source));
        self
    }

    /// Where the router reads the protected-resource metadata it publishes,
    /// if it publishes any.
    #[must_use]
    pub fn protected_resource_metadata(&self) -> Option<&Arc<dyn ResourceMetadataSource>> {
        self.resource_metadata.as_ref()
    }

    /// Page `tools/list` at most `size` tools long.
    ///
    /// A page that stops short of the end carries a `nextCursor` the client
    /// echoes back as `params.cursor` (see [`crate::mcp::pagination`]). Without
    /// a page size (the default) every tool after the cursor is one page, and
    /// none carries a `nextCursor`. Every conforming client follows the cursor,
    /// but one that does not would silently see only the first page, so a host
    /// opts in once it knows its clients.
    #[must_use]
    pub fn with_list_page_size(mut self, size: NonZeroUsize) -> Self {
        self.list_page_size = Some(size);
        self
    }

    /// Install a host [`ToolDispatcher`] that owns `tools/list` and `tools/call`
    /// (per-caller views, quota, execution, usage). When installed it replaces
    /// the built-in registry for both tool methods.
    #[must_use]
    pub fn with_tool_dispatcher(mut self, dispatcher: Arc<dyn ToolDispatcher<S>>) -> Self {
        self.tool_dispatcher = Some(dispatcher);
        self
    }

    /// Install a host [`MethodHandler`] for methods the engine doesn't natively
    /// serve (`resources/*`, `prompts/*`, `sampling/*`, …). Unknown methods are
    /// offered to it before falling through to method-not-found.
    #[must_use]
    pub fn with_method_handler(mut self, handler: Arc<dyn MethodHandler<S>>) -> Self {
        self.method_handler = Some(handler);
        self
    }

    /// Enable the `io.modelcontextprotocol/tasks` extension, backed by the given
    /// manager.
    ///
    /// Installing a manager makes the server serve `tasks/get`, `tasks/update`
    /// and `tasks/cancel`, advertise the extension in `server/discover`, and
    /// honour a [`CallToolOutcome::Task`] from the dispatcher. Without one the
    /// extension is absent end-to-end: the methods report method-not-found and
    /// a dispatcher returning a task handle is refused, so a half-configured
    /// server cannot advertise a capability it will not serve.
    #[must_use]
    pub fn with_task_manager(mut self, manager: Arc<TaskManager>) -> Self {
        self.task_manager = Some(manager);
        self
    }

    /// Install an [`Observer`] that sees every dispatched message start and
    /// complete, with a typed outcome, inside the span it chose.
    ///
    /// Without one (the default), dispatch is not observed and costs nothing
    /// extra. See [`crate::mcp::observe`].
    #[must_use]
    pub fn with_observer(mut self, observer: Arc<dyn Observer>) -> Self {
        self.observer = Some(observer);
        self
    }

    /// Set which tool payloads the observer may see, how they are redacted,
    /// and how much of each. [`PayloadCapturePolicy::disabled`] by default.
    #[must_use]
    pub fn with_payload_capture(mut self, policy: PayloadCapturePolicy) -> Self {
        self.payload_capture = policy;
        self
    }

    /// Keep Streamable HTTP sessions (revision 2025-11-25): `initialize`
    /// mints an `Mcp-Session-Id`, the client sends it back, and the session
    /// carries what an `initialize`-era client declares once — its
    /// capabilities, and the log level it sets with `logging/setLevel` — to
    /// its later requests. A session idle for `ttl` ends
    /// ([`DEFAULT_SESSION_TTL`] is a sensible one), and the client may end it
    /// with `DELETE /mcp`.
    ///
    /// This is what lets a tool sample or elicit from an `initialize`-era
    /// client over HTTP, and log to it at the level it asked for: without a
    /// session the server cannot know the client declared either.
    ///
    /// Off by default. Sessions live in this process's memory, so a service
    /// running several instances behind a load balancer turns them on only
    /// with session affinity — a client whose request reaches an instance
    /// that never minted its session is told the session is gone, and must
    /// initialize again. A request without `Mcp-Session-Id` is still served,
    /// sessionless, exactly as on a server without sessions, so a client that
    /// never initializes keeps working; and revision 2026-07-28, which has no
    /// sessions, is unaffected. stdio needs none of this: a connection is one
    /// session.
    ///
    /// Anyone who can reach `initialize` can start a session, so the store is
    /// bounded ([`Self::with_http_session_limits`]): a caller at its own limit
    /// gives up its least recently used idle session for the new one, and a
    /// server holding its total limit answers `initialize` with 503 until one
    /// ends or expires.
    #[must_use]
    pub fn with_http_sessions(mut self, ttl: Duration) -> Self {
        self.sessions = Some(Arc::new(SessionStore::new(ttl, self.session_limits)));
        self
    }

    /// Hold at most `total` HTTP sessions at once, at most `per_caller` of
    /// them for one caller identity ([`DEFAULT_MAX_HTTP_SESSIONS`] and
    /// [`DEFAULT_MAX_HTTP_SESSIONS_PER_CALLER`] unless set). Takes effect with
    /// [`Self::with_http_sessions`], before or after it.
    ///
    /// Every client the auth hook cannot tell apart counts as one caller, so
    /// a server serving many anonymous clients raises `per_caller` to the
    /// number it expects to hold a session at once.
    #[must_use]
    pub fn with_http_session_limits(
        mut self,
        total: NonZeroUsize,
        per_caller: NonZeroUsize,
    ) -> Self {
        self.session_limits = SessionLimits { total, per_caller };
        if let Some(store) = &self.sessions {
            self.sessions = Some(Arc::new(SessionStore::new(
                store.ttl(),
                self.session_limits,
            )));
        }
        self
    }

    /// How long a call waits for its client to answer a server request
    /// (sampling, elicitation) before giving up with
    /// [`ClientRequestError::TimedOut`](crate::mcp::client_channel::ClientRequestError::TimedOut)
    /// ([`DEFAULT_CLIENT_REQUEST_TIMEOUT`] unless set).
    #[must_use]
    pub fn with_client_request_timeout(mut self, timeout: Duration) -> Self {
        self.client_request_timeout = timeout;
        self
    }

    /// The HTTP session store, when sessions are on.
    pub(crate) fn sessions(&self) -> Option<&Arc<SessionStore>> {
        self.sessions.as_ref()
    }

    /// The connection a call over HTTP reaches its client through: messages
    /// go out on `outbound` (the call's event stream; none when the client
    /// accepts no event stream), answers come back through this server's
    /// pending table, and `session` is the one the request runs in. The
    /// caller is `ctx` presenting the bearer `credential`.
    pub(crate) fn http_client_connection(
        &self,
        outbound: Option<mpsc::UnboundedSender<JsonRpcMessage>>,
        session: Option<Arc<Session>>,
        ctx: &ToolContext,
        credential: Option<&str>,
    ) -> ClientConnection {
        let caller = CallerKey::http(ctx, session.as_ref().and_then(|s| s.id()), credential);
        ClientConnection::new(
            outbound,
            Arc::clone(&self.pending),
            session,
            caller,
            self.client_request_timeout,
        )
    }

    /// How long a call waits for its client's answer.
    pub(crate) const fn client_request_timeout(&self) -> Duration {
        self.client_request_timeout
    }

    /// Hand a client's `response`, sent over HTTP by the caller `ctx`
    /// presenting the bearer `credential` in the session `session_id` names,
    /// to the server request it answers. Returns whether a call was waiting
    /// for it; an answer from any other caller, or to a request no longer
    /// waiting, reaches nothing.
    pub(crate) fn deliver_client_response(
        &self,
        ctx: &ToolContext,
        session_id: Option<&str>,
        credential: Option<&str>,
        response: JsonRpcResponse,
    ) -> bool {
        self.pending
            .deliver(&CallerKey::http(ctx, session_id, credential), response)
    }

    /// The capabilities to advertise, with the tasks extension merged in when a
    /// [`TaskManager`] is installed.
    fn advertised_capabilities(&self) -> ServerCapabilities {
        let mut capabilities = self.capabilities.clone();
        if self.task_manager.is_some() {
            capabilities
                .extensions
                .get_or_insert_with(HashMap::new)
                .entry(TASKS_EXTENSION_ID.to_owned())
                .or_insert_with(|| Value::Object(serde_json::Map::new()));
        }
        capabilities
    }

    /// Build a `MissingRequiredClientCapabilityError` (-32021) naming what the
    /// client failed to declare.
    fn missing_capability_error(id: Option<Value>, capability: &str) -> JsonRpcResponse {
        let data = serde_json::json!({ "requiredCapabilities": [capability] });
        JsonRpcResponse::error_with_data(
            id,
            MISSING_REQUIRED_CLIENT_CAPABILITY,
            format!("Request requires the undeclared client capability '{capability}'"),
            data,
        )
    }

    /// Map a [`TaskError`] onto its JSON-RPC response.
    ///
    /// A task belonging to another owner is reported as absent, never as
    /// forbidden, so a response cannot confirm that someone else's task exists.
    fn task_error_response(id: Option<Value>, error: &TaskError) -> JsonRpcResponse {
        match error {
            TaskError::NotFound(_)
            | TaskError::InvalidState { .. }
            | TaskError::InvalidInput { .. } => {
                JsonRpcResponse::error(id, INVALID_PARAMS, error.to_string())
            }
            TaskError::Detached(_) | TaskError::Store(_) => {
                JsonRpcResponse::error(id, INTERNAL_ERROR, error.to_string())
            }
        }
    }

    /// Read the required `taskId` parameter from a `tasks/*` request.
    fn task_id_param(params: Option<&Value>) -> Result<TaskId, String> {
        params
            .and_then(|p| p.get("taskId"))
            .and_then(Value::as_str)
            .map(TaskId::new)
            .ok_or_else(|| "Missing required parameter 'taskId'".to_owned())
    }

    /// Serve `tasks/get`, `tasks/update` and `tasks/cancel`.
    ///
    /// Only reachable in the modern era and only when the caller declared the
    /// extension — both gates are applied by [`Self::process_modern`].
    async fn handle_task_method(
        &self,
        manager: &TaskManager,
        method: &str,
        id: Option<Value>,
        params: Option<&Value>,
        ctx: &ToolContext,
    ) -> JsonRpcResponse {
        let task_id = match Self::task_id_param(params) {
            Ok(task_id) => task_id,
            Err(reason) => return JsonRpcResponse::error(id, INVALID_PARAMS, reason),
        };
        let owner = TaskOwner {
            user_id: ctx.user_id.clone(),
            tenant_id: ctx.tenant_id.clone(),
        };

        match method {
            task_methods::TASKS_GET => match manager.get(&owner, &task_id).await {
                Ok(task) => Self::success_or_error(id, &GetTaskResult::new(task)),
                Err(e) => Self::task_error_response(id, &e),
            },
            task_methods::TASKS_UPDATE => {
                let Some(responses) = params
                    .and_then(|p| p.get("inputResponses"))
                    .and_then(Value::as_object)
                else {
                    return JsonRpcResponse::error(
                        id,
                        INVALID_PARAMS,
                        "Missing required object parameter 'inputResponses'".to_owned(),
                    );
                };
                match manager
                    .apply_input(&owner, &task_id, responses.clone())
                    .await
                {
                    Ok(_) => Self::success_or_error(id, &TaskAck::new()),
                    Err(e) => Self::task_error_response(id, &e),
                }
            }
            task_methods::TASKS_CANCEL => match manager.cancel(&owner, &task_id).await {
                Ok(_) => Self::success_or_error(id, &TaskAck::new()),
                Err(e) => Self::task_error_response(id, &e),
            },
            other => {
                JsonRpcResponse::error(id, METHOD_NOT_FOUND, format!("Method not found: {other}"))
            }
        }
    }

    /// Authenticate a request via the configured [`AuthHook`], or yield the
    /// default anonymous [`ToolContext`] when no hook is installed.
    ///
    /// # Errors
    /// Returns the hook's [`AuthError`] (401/403/429/500) when authentication fails.
    pub async fn authenticate(&self, request: &JsonRpcRequest) -> Result<ToolContext, AuthError> {
        match &self.auth_hook {
            Some(hook) => hook.authenticate(request, &self.state).await,
            None => Ok(ToolContext::default()),
        }
    }

    /// Route a raw JSON string to the appropriate MCP handler
    ///
    /// Reads the string with [`JsonRpcRequest::parse`], dispatches it, and
    /// returns the response. Returns `None` for notifications; a message that
    /// is not a Request is answered with the parse error (-32700) or invalid
    /// request error (-32600) `parse` produced.
    pub async fn handle_raw(&self, raw: &str) -> Option<JsonRpcResponse> {
        match JsonRpcRequest::parse(raw) {
            Ok(request) => self.handle_request(request).await,
            Err(refusal) => Some(*refusal),
        }
    }

    /// Route a parsed JSON-RPC request under the default anonymous context.
    ///
    /// Convenience for transports without authentication (e.g. stdio). See
    /// [`Self::handle_request_with_context`] for the authenticated path.
    pub async fn handle_request(&self, request: JsonRpcRequest) -> Option<JsonRpcResponse> {
        self.handle_request_with_context(request, &ToolContext::default())
            .await
    }

    /// Route a parsed JSON-RPC request, dispatching tool calls under the given
    /// per-call [`ToolContext`] (resolved by the transport's auth hook).
    ///
    /// Performs era detection on each request: one carrying modern per-request
    /// `_meta` (revision 2026-07-28) is served statelessly via
    /// `Self::process_modern`; otherwise it follows the legacy
    /// `initialize`/session path. A transport that carried an
    /// `MCP-Protocol-Version` header leaves it in the request metadata, and
    /// the header and body must agree (see [`ModernRequestMeta::detect`]).
    /// Returns `None` for notifications (no id).
    pub async fn handle_request_with_context(
        &self,
        request: JsonRpcRequest,
        ctx: &ToolContext,
    ) -> Option<JsonRpcResponse> {
        match &self.observer {
            Some(observer) => {
                observe(
                    observer.as_ref(),
                    &self.payload_capture,
                    request,
                    |request| self.dispatch(request, ctx),
                )
                .await
            }
            None => self.dispatch(request, ctx).await,
        }
    }

    /// [`Self::handle_request_with_context`] without the observer.
    async fn dispatch(
        &self,
        request: JsonRpcRequest,
        ctx: &ToolContext,
    ) -> Option<JsonRpcResponse> {
        // Validate JSON-RPC protocol version
        if request.jsonrpc != JSONRPC_VERSION {
            return Some(JsonRpcResponse::error(
                request.id,
                INVALID_REQUEST,
                format!("Unsupported JSON-RPC version: {}", request.jsonrpc),
            ));
        }

        // Notifications have no id and expect no response
        let Some(request_id) = request.id.clone() else {
            self.handle_notification(&request, ctx);
            return None;
        };

        // `initialize` MUST NOT be cancelled; every other request is
        // registered so `notifications/cancelled` can reach it.
        if request.method == "initialize" {
            return Some(self.route(request, ctx).await);
        }
        let in_flight = self.in_flight.register(ctx, &request_id);
        let ctx = ctx.clone().with_cancellation(in_flight.token().clone());
        // A dispatch dropped before it answers — its HTTP connection closed,
        // the host gave up on it — fires the request's token, so work the
        // tool runs outside this future stops as the future does. Closing
        // the connection is how a caller no notification can reach (see
        // `mcp::cancellation`) cancels; an answered request leaves its token
        // alone for whatever the tool handed it to.
        let unanswered = in_flight.token().clone().drop_guard();
        let response = tokio::select! {
            biased;
            // The client will not read a cancelled request's response, so the
            // server sends none, and dropping the dispatch future ends the
            // work at its next await.
            () = in_flight.token().cancelled() => {
                debug!(%request_id, "Request cancelled by the client, no response");
                None
            }
            response = self.route(request, &ctx) => Some(response),
        };
        unanswered.disarm();
        response
    }

    /// Era detection — see `mcp::modern` + the dual-era spec.
    async fn route(&self, request: JsonRpcRequest, ctx: &ToolContext) -> JsonRpcResponse {
        // Every handler reads this request's `_meta` off the context, typed,
        // rather than reaching back into the raw params.
        let ctx = ctx
            .clone()
            .with_meta(RequestMeta::from_params(request.params.as_ref()));
        let header = request
            .get_metadata(PROTOCOL_VERSION_HEADER)
            .map(String::as_str);
        let progress_token = ctx.meta.progress_token();
        let logging = self.capabilities.logging.is_some();
        match ModernRequestMeta::detect(header, request.params.as_ref()) {
            ModernMeta::Malformed(reason) => {
                JsonRpcResponse::error(request.id, INVALID_PARAMS, reason)
            }
            ModernMeta::HeaderMismatch(reason) => {
                JsonRpcResponse::error(request.id, HEADER_MISMATCH, reason)
            }
            ModernMeta::Modern(meta) => {
                let log_level = meta.log_level.as_deref().and_then(LogLevel::from_wire);
                let client = ctx.client.for_modern_call(
                    progress_token,
                    log_level,
                    logging,
                    ctx.cancellation.clone(),
                );
                let ctx = ToolContext { client, ..ctx };
                self.process_modern(request, *meta, &ctx).await
            }
            ModernMeta::Legacy => {
                let client =
                    ctx.client
                        .for_legacy_call(progress_token, logging, ctx.cancellation.clone());
                let ctx = ToolContext { client, ..ctx };
                self.process_legacy(request, &ctx).await
            }
        }
    }

    /// Act on a notification. `notifications/cancelled` fires the named
    /// request's token when that request is still being served for the same
    /// caller, in the same session; every other notification needs nothing
    /// from a stateless server.
    fn handle_notification(&self, request: &JsonRpcRequest, ctx: &ToolContext) {
        if request.method != NOTIFICATIONS_CANCELLED {
            debug!(method = %request.method, "Received notification, no response");
            return;
        }
        if let Some(request_id) = cancelled_request_id(request.params.as_ref()) {
            let found = self.in_flight.cancel(ctx, request_id);
            debug!(%request_id, found, "Cancellation received");
        } else {
            debug!("Cancellation notification names no requestId");
        }
    }

    /// Dispatch a legacy (`initialize`/session) request.
    async fn process_legacy(&self, request: JsonRpcRequest, ctx: &ToolContext) -> JsonRpcResponse {
        match request.method.as_str() {
            "initialize" => self.handle_initialize(request.id, request.params.as_ref(), ctx),
            // Served only by a server that declares `logging`; otherwise the
            // method is as unknown here as the capability is unadvertised.
            LOGGING_SET_LEVEL if self.capabilities.logging.is_some() => {
                Self::handle_set_level(request.id, request.params.as_ref(), ctx)
            }
            "tools/list" => {
                self.handle_tools_list(request.id, request.params.as_ref(), ctx)
                    .await
            }
            // `allow_tasks: false` — the extension exists only in the modern
            // era, so a legacy client can never be handed a task handle it has
            // no contract for (and whose response would skip `resultType`).
            "tools/call" => {
                let headers = request.headers.as_ref();
                self.handle_tools_call(request.id, request.params, ctx, false, false, headers)
                    .await
            }
            "server/discover" => self.handle_server_discover(request.id),
            "ping" => JsonRpcResponse::success(request.id, Value::Object(serde_json::Map::new())),
            other => {
                self.handle_unknown_method(other, request.id, request.params, ctx)
                    .await
            }
        }
    }

    /// Dispatch a modern (2026-07-28, stateless per-request `_meta`) request.
    ///
    /// Rejects unsupported protocol versions with `UnsupportedProtocolVersionError`
    /// (-32004), routes the operation through the shared handlers, and frames a
    /// successful result with `resultType`. The methods the revision removed
    /// ([`REMOVED_METHODS`]: `initialize`, `ping`, `logging/setLevel`,
    /// `resources/subscribe`, `resources/unsubscribe`) are answered
    /// method-not-found here, before any host [`MethodHandler`] sees them: a
    /// host serving one for its legacy clients would otherwise serve it to a
    /// modern client the revision says must not get it.
    async fn process_modern(
        &self,
        request: JsonRpcRequest,
        meta: ModernRequestMeta,
        ctx: &ToolContext,
    ) -> JsonRpcResponse {
        if !self.supports_version(&meta.protocol_version) {
            return self.unsupported_version_error(request.id, &meta.protocol_version);
        }

        // Capabilities are declared per request in this era; a server MUST NOT
        // infer them from an earlier one. Carry this request's declaration into
        // the context so dispatch can honour the extension opt-in.
        let ctx = ctx
            .clone()
            .with_client_capabilities(meta.client_capabilities);
        let declares_tasks = ctx.supports_tasks();

        if REMOVED_METHODS.contains(&request.method.as_str()) {
            return JsonRpcResponse::error(
                request.id,
                METHOD_NOT_FOUND,
                format!("Method not found: {}", request.method),
            );
        }

        let response = match request.method.as_str() {
            "server/discover" => self.handle_server_discover(request.id),
            "tools/list" => {
                self.handle_tools_list(request.id, request.params.as_ref(), &ctx)
                    .await
            }
            "tools/call" => {
                let headers = request.headers.as_ref();
                self.handle_tools_call(
                    request.id,
                    request.params,
                    &ctx,
                    true,
                    declares_tasks,
                    headers,
                )
                .await
            }
            method @ (task_methods::TASKS_GET
            | task_methods::TASKS_UPDATE
            | task_methods::TASKS_CANCEL) => match &self.task_manager {
                // Serving a tasks/* method to a client that never declared the
                // extension is exactly the -32021 case.
                Some(manager) if declares_tasks => {
                    self.handle_task_method(
                        manager,
                        method,
                        request.id,
                        request.params.as_ref(),
                        &ctx,
                    )
                    .await
                }
                Some(_) => Self::missing_capability_error(request.id, TASKS_EXTENSION_ID),
                None => {
                    self.handle_unknown_method(method, request.id, request.params, &ctx)
                        .await
                }
            },
            other => {
                self.handle_unknown_method(other, request.id, request.params, &ctx)
                    .await
            }
        };

        Self::frame_modern_result(&request.method, response)
    }

    /// Whether the server advertises and accepts the given protocol revision.
    fn supports_version(&self, version: &str) -> bool {
        self.supported_versions.iter().any(|v| v == version)
    }

    /// Whether the server accepts `version`, for a transport that must judge a
    /// revision before dispatch.
    ///
    /// The HTTP transport reads `MCP-Protocol-Version` off every request after
    /// `initialize`: on a stateless server that header is the client's standing
    /// assertion of what was negotiated, and there is no session to check it
    /// against. Refusing an unsupported one there is the only place it can be
    /// refused, which is why this is public while `Self::supports_version` is
    /// not.
    ///
    /// Besides every advertised revision, a server serving the current
    /// `initialize` era ([`PROTOCOL_VERSION`]) accepts the earlier ones that
    /// era serves unchanged on a request ([`EARLIER_LEGACY_REVISIONS`]):
    /// Streamable HTTP tells a server to read a request carrying no header as
    /// 2025-03-26, and this one serves such a request, so refusing the same
    /// request when it names 2025-03-26 would contradict itself.
    #[must_use]
    pub fn accepts_protocol_version(&self, version: &str) -> bool {
        self.supports_version(version)
            || (self.supports_version(PROTOCOL_VERSION)
                && EARLIER_LEGACY_REVISIONS.contains(&version))
    }

    /// The revisions this server advertises, for a transport building an
    /// `UnsupportedProtocolVersionError` body.
    #[must_use]
    pub fn advertised_protocol_versions(&self) -> &[String] {
        &self.supported_versions
    }

    /// The instructions to advertise in this handshake, resolved now.
    ///
    /// Called once per `initialize` and per `server/discover` rather than read
    /// from a field captured at build time, which is what lets a live
    /// [`InstructionsSource`] reach clients without a restart.
    fn advertised_instructions(&self) -> Option<String> {
        self.instructions
            .as_ref()
            .and_then(|source| source.instructions())
    }

    /// Handle `initialize` — negotiate the protocol version and advertise the
    /// server's identity, capabilities, and instructions.
    ///
    /// Echoes the client's requested version when supported; otherwise responds
    /// with the server's current legacy revision (the spec lets the client then
    /// decide whether to proceed).
    ///
    /// On a transport that keeps a session the client's declared capabilities
    /// are recorded there, which is what lets a later call sample or elicit.
    fn handle_initialize(
        &self,
        id: Option<Value>,
        params: Option<&Value>,
        ctx: &ToolContext,
    ) -> JsonRpcResponse {
        let init = params.and_then(|p| serde_json::from_value::<InitializeRequest>(p.clone()).ok());
        if let Some(session) = ctx.client.session() {
            session.record_capabilities(params.and_then(|p| p.get("capabilities")));
        }

        if let Some(req) = &init {
            debug!(
                client = %req.client_info.name,
                version = %req.client_info.version,
                protocol = %req.protocol_version,
                "MCP client connected"
            );
        }

        let negotiated_version = match &init {
            Some(req) if self.supports_version(&req.protocol_version) => {
                req.protocol_version.clone()
            }
            _ => PROTOCOL_VERSION.to_owned(),
        };

        let result = InitializeResponse::new(
            negotiated_version,
            ServerInfo::new(self.name.clone(), self.version.clone()),
            self.capabilities.clone(),
            self.advertised_instructions(),
        );

        Self::success_or_error(id, &result)
    }

    /// Handle `logging/setLevel` — record the minimum level the client wants
    /// log messages at on its session.
    ///
    /// A request with no session — HTTP without
    /// [`Self::with_http_sessions`], or a client that never initialized — has
    /// nowhere to keep the level, and is refused rather than told `{}` for a
    /// level no later call would honour.
    fn handle_set_level(
        id: Option<Value>,
        params: Option<&Value>,
        ctx: &ToolContext,
    ) -> JsonRpcResponse {
        let Some(level) = params
            .and_then(|p| p.get("level"))
            .and_then(Value::as_str)
            .and_then(LogLevel::from_wire)
        else {
            return JsonRpcResponse::error(
                id,
                INVALID_PARAMS,
                "logging/setLevel needs a 'level' naming one of debug, info, notice, warning, \
                 error, critical, alert, emergency"
                    .to_owned(),
            );
        };
        let Some(session) = ctx.client.session() else {
            return JsonRpcResponse::error(
                id,
                INVALID_REQUEST,
                "logging/setLevel needs a session to keep the level in: initialize over stdio, \
                 or over HTTP on a server that keeps sessions, and send its Mcp-Session-Id"
                    .to_owned(),
            );
        };
        session.set_log_level(level);
        JsonRpcResponse::success(id, Value::Object(serde_json::Map::new()))
    }

    /// Handle the modern `server/discover` RPC — advertise the supported
    /// protocol versions, capabilities, and identity. Answerable on either era
    /// and carries no session state.
    fn handle_server_discover(&self, id: Option<Value>) -> JsonRpcResponse {
        let discover = DiscoverResult::new(
            self.supported_versions.clone(),
            self.advertised_capabilities(),
            ServerInfo::new(self.name.clone(), self.version.clone()),
            self.advertised_instructions(),
        );
        Self::success_or_error(id, &discover)
    }

    /// Build an `UnsupportedProtocolVersionError` (-32004) listing the versions
    /// the server supports and echoing the requested one.
    fn unsupported_version_error(&self, id: Option<Value>, requested: &str) -> JsonRpcResponse {
        let data = serde_json::json!({
            "supported": self.supported_versions,
            "requested": requested,
        });
        JsonRpcResponse::error_with_data(
            id,
            UNSUPPORTED_PROTOCOL_VERSION,
            "Unsupported protocol version",
            data,
        )
    }

    /// Frame a modern response's successful result with a `resultType` (defaults
    /// to `"complete"`), as required by revision 2026-07-28, and — when `method`
    /// is one whose result the revision makes cacheable — with the `ttlMs` and
    /// `cacheScope` it requires there. Error responses and non-object results
    /// pass through unchanged.
    fn frame_modern_result(method: &str, mut response: JsonRpcResponse) -> JsonRpcResponse {
        if let Some(obj) = response.result.as_mut().and_then(Value::as_object_mut) {
            obj.entry("resultType")
                .or_insert_with(|| Value::String("complete".to_owned()));
            frame_cacheable_result(method, obj);
        }
        response
    }

    /// Serialize a result value into a success response, or an internal error.
    fn success_or_error<T: Serialize>(id: Option<Value>, value: &T) -> JsonRpcResponse {
        match serde_json::to_value(value) {
            Ok(val) => JsonRpcResponse::success(id, val),
            Err(e) => {
                JsonRpcResponse::error(id, INTERNAL_ERROR, format!("Serialization error: {e}"))
            }
        }
    }

    /// Offer a method the engine doesn't natively serve to the host
    /// [`MethodHandler`], falling through to method-not-found when there is no
    /// handler or it declines the method.
    async fn handle_unknown_method(
        &self,
        method: &str,
        id: Option<Value>,
        params: Option<Value>,
        ctx: &ToolContext,
    ) -> JsonRpcResponse {
        if let Some(handler) = &self.method_handler {
            if let Some(response) = handler
                .handle(method, id.clone(), params, &self.state, ctx)
                .await
            {
                return response;
            }
        }
        debug!(method, "Unknown MCP method");
        JsonRpcResponse::error(id, METHOD_NOT_FOUND, format!("Method not found: {method}"))
    }

    /// Handle `tools/list` — return the tool definitions visible to the caller.
    ///
    /// Uses the host [`ToolDispatcher`] when installed (e.g. for tenant
    /// scoping); otherwise lists the registry's tools, minus the `ADMIN_ONLY`
    /// ones when `ctx` is not admin.
    ///
    /// That filter matters because it makes discovery agree with dispatch.
    /// [`ToolRegistry::execute`] has always refused an `ADMIN_ONLY` tool to a
    /// non-admin caller, but this branch used to list every tool regardless, so
    /// a server with no dispatcher advertised the names, descriptions and input
    /// schemas of its admin tools to anyone — then refused the call. Nothing in
    /// the fleet was exposed, because the one host that declares `ADMIN_ONLY`
    /// tools installs a dispatcher; the trap was that any host adding its first
    /// admin-only tool without one would leak it silently.
    ///
    /// Each definition carries its [`Tool::def_hash`] at
    /// `_meta["ai.dravr.vault/tool"].def_hash`.
    ///
    /// The tools are listed in name order and paged per
    /// [`Self::with_list_page_size`], resuming after `params.cursor`; a cursor
    /// this server never issued is `-32602`.
    async fn handle_tools_list(
        &self,
        id: Option<Value>,
        params: Option<&Value>,
        ctx: &ToolContext,
    ) -> JsonRpcResponse {
        let definitions = match &self.tool_dispatcher {
            Some(dispatcher) => dispatcher.list_tools(&self.state, ctx).await,
            None => self.tools.list_definitions_for(ctx.is_admin),
        };
        // Every listed definition carries its hash, whoever built the list,
        // so a client can pin what it approved (`Tool::def_hash`).
        let definitions: Vec<Tool> = definitions.into_iter().map(Tool::with_def_hash).collect();
        let page = match cursor_param(params).and_then(|cursor| {
            paginate(definitions, cursor, self.list_page_size, |tool| {
                tool.name.as_str()
            })
        }) {
            Ok(page) => page,
            Err(invalid) => return JsonRpcResponse::error(id, INVALID_PARAMS, invalid.to_string()),
        };
        match serde_json::to_value(page.items) {
            Ok(tools) => {
                let mut result = serde_json::Map::new();
                result.insert("tools".to_owned(), tools);
                if let Some(next_cursor) = page.next_cursor {
                    result.insert("nextCursor".to_owned(), Value::String(next_cursor));
                }
                JsonRpcResponse::success(id, Value::Object(result))
            }
            Err(e) => {
                JsonRpcResponse::error(id, INTERNAL_ERROR, format!("Serialization error: {e}"))
            }
        }
    }

    /// Handle `tools/call` — dispatch to the named tool handler under `ctx`.
    ///
    /// `modern` is true for a modern-era call, the only kind whose result can
    /// carry a `resultType` and so the only kind a
    /// [`CallToolOutcome::InputRequired`] may answer. `allow_tasks` is true
    /// only for a modern-era call whose client declared the tasks extension;
    /// it gates whether the dispatcher's [`CallToolOutcome::Task`] may be
    /// framed as a handle.
    ///
    /// `headers` are the HTTP headers a transport forwarded, `None` for one
    /// that carries none (stdio, an in-process call). With them, the call's
    /// `Mcp-Param-*` mirrors are held to the arguments the tool's input schema
    /// annotates with `x-mcp-header` before it runs, and a `modern` call must
    /// carry every mirror whose argument it passes (SEP-2243). That check
    /// needs the tool's schema, so it is made here and not by the transport:
    /// only dispatch knows which tool, under which caller's view, the name
    /// resolves to.
    async fn handle_tools_call(
        &self,
        id: Option<Value>,
        params: Option<Value>,
        ctx: &ToolContext,
        modern: bool,
        allow_tasks: bool,
        headers: Option<&HashMap<String, Value>>,
    ) -> JsonRpcResponse {
        let call: ToolCall = match params {
            Some(p) => match serde_json::from_value(p) {
                Ok(cp) => cp,
                Err(e) => {
                    return JsonRpcResponse::error(
                        id,
                        INVALID_PARAMS,
                        format!("Invalid params: {e}"),
                    );
                }
            },
            None => {
                return JsonRpcResponse::error(
                    id,
                    INVALID_PARAMS,
                    "Missing params for tools/call".to_owned(),
                );
            }
        };

        if let Some(headers) = headers.filter(|h| modern || carries_param_header(h)) {
            if let Some(schema) = self.input_schema_of(&call.name, ctx).await {
                if let Err(reason) =
                    check_param_headers(&schema, call.arguments.as_ref(), headers, modern)
                {
                    return JsonRpcResponse::error(id, HEADER_MISMATCH, reason);
                }
            }
        }

        let arguments = call
            .arguments
            .unwrap_or_else(|| Value::Object(serde_json::Map::new()));
        // A retry after an input-required answer carries the client's answers
        // and the echoed state; the tool reads them off its context.
        let ctx = &ToolContext {
            input_responses: call.input_responses,
            request_state: call.request_state,
            ..ctx.clone()
        };

        // A host dispatcher owns the whole call (quota, exec, usage); otherwise
        // execute against the built-in registry, which is always synchronous.
        let outcome = match &self.tool_dispatcher {
            Some(dispatcher) => {
                dispatcher
                    .call_tool(&call.name, &self.state, ctx, arguments)
                    .await
            }
            None => self
                .tools
                .execute(&call.name, &self.state, ctx, arguments)
                .await
                .map_or(CallToolOutcome::UnknownTool, CallToolOutcome::from),
        };

        match outcome {
            CallToolOutcome::Immediate(result) => Self::tool_response_result(id, &result),
            // MCP lists an unknown tool among the protocol errors, answered
            // with a JSON-RPC error rather than an `isError` result (2025-06-18
            // server/tools §Error Handling, whose example is this code).
            CallToolOutcome::UnknownTool => {
                JsonRpcResponse::error(id, INVALID_PARAMS, format!("Unknown tool: {}", call.name))
            }
            // The specification forbids handing a task to a client that did not
            // declare the extension, so a dispatcher that mints one anyway is a
            // host bug — surface it rather than emitting a non-conformant reply.
            CallToolOutcome::Task(task) if allow_tasks && self.task_manager.is_some() => {
                Self::success_or_error(id, &CreateTaskResult::new(*task))
            }
            CallToolOutcome::Task(_) => JsonRpcResponse::error(
                id,
                INTERNAL_ERROR,
                "Tool returned a task handle, but this call may not be answered asynchronously"
                    .to_owned(),
            ),
            CallToolOutcome::InputRequired(input) if modern => Self::success_or_error(id, &input),
            // A legacy result has no `resultType`, so a legacy client would
            // read the request for input as a malformed tool result.
            CallToolOutcome::InputRequired(_) => JsonRpcResponse::error(
                id,
                INTERNAL_ERROR,
                "Tool asked for input, but a legacy-era call cannot carry an input-required result"
                    .to_owned(),
            ),
        }
    }

    /// The input schema of the tool `name` resolves to for this caller: the
    /// host dispatcher's view when one is installed, else the registry's.
    /// `None` for a name nothing resolves, which the call then reports.
    async fn input_schema_of(&self, name: &str, ctx: &ToolContext) -> Option<Value> {
        match &self.tool_dispatcher {
            Some(dispatcher) => dispatcher
                .list_tools(&self.state, ctx)
                .await
                .into_iter()
                .find(|tool| tool.name == name)
                .map(|tool| tool.input_schema),
            None => self.tools.definition_of(name).map(|tool| tool.input_schema),
        }
    }

    /// Serialize a [`ToolResponse`] into a `tools/call` success response, or an
    /// internal error if serialization fails.
    fn tool_response_result(id: Option<Value>, result: &ToolResponse) -> JsonRpcResponse {
        match serde_json::to_value(result) {
            Ok(val) => JsonRpcResponse::success(id, val),
            Err(e) => JsonRpcResponse::error(
                id,
                INTERNAL_ERROR,
                format!("Result serialization error: {e}"),
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::PARSE_ERROR;
    use crate::mcp::schema::{Tool, ToolResponse, DEF_HASH_FIELD, TOOL_META_KEY};
    use crate::mcp::tool::{McpTool, ToolCapabilities};
    use serde_json::json;
    use std::sync::{PoisonError, RwLock};

    struct TestState;

    struct PingTool;

    #[async_trait::async_trait]
    impl McpTool<TestState> for PingTool {
        fn definition(&self) -> Tool {
            Tool {
                name: "ping_tool".to_owned(),
                description: "Returns pong".to_owned(),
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
            _state: &Arc<TestState>,
            _ctx: &ToolContext,
            _arguments: Value,
        ) -> ToolResponse {
            ToolResponse::text("pong".to_owned())
        }
    }

    struct AdminOnlyTool;

    #[async_trait::async_trait]
    impl McpTool<TestState> for AdminOnlyTool {
        fn definition(&self) -> Tool {
            Tool {
                name: "admin_tool".to_owned(),
                description: "Operator only".to_owned(),
                input_schema: json!({"type": "object"}),
                output_schema: None,
                annotations: None,
                execution: None,
                security_schemes: None,
                meta: None,
            }
        }

        fn capabilities(&self) -> ToolCapabilities {
            ToolCapabilities::ADMIN_ONLY
        }

        async fn execute(
            &self,
            _state: &Arc<TestState>,
            _ctx: &ToolContext,
            _arguments: Value,
        ) -> ToolResponse {
            ToolResponse::text("admin pong".to_owned())
        }
    }

    /// Grants admin to any caller presenting the token `admin`.
    struct AdminIfTokenHook;

    #[async_trait::async_trait]
    impl AuthHook<TestState> for AdminIfTokenHook {
        async fn authenticate(
            &self,
            request: &JsonRpcRequest,
            _state: &Arc<TestState>,
        ) -> Result<ToolContext, AuthError> {
            Ok(ToolContext {
                is_admin: request.auth_token.as_deref() == Some("admin"),
                ..ToolContext::default()
            })
        }
    }

    /// A registry holding one public and one `ADMIN_ONLY` tool, and no
    /// [`ToolDispatcher`] — the shape whose `tools/list` used to leak.
    fn make_server_with_admin_tool() -> McpServer<TestState> {
        let mut registry = ToolRegistry::new();
        registry.register(Box::new(PingTool));
        registry.register(Box::new(AdminOnlyTool));
        McpServer::new("test-server", "0.1.0", registry, Arc::new(TestState))
    }

    fn listed_names(resp: &JsonRpcResponse) -> Vec<String> {
        resp.result
            .as_ref()
            .and_then(|r| r["tools"].as_array())
            .expect("tools array") // Safe: test assertion
            .iter()
            .map(|t| t["name"].as_str().unwrap_or_default().to_owned())
            .collect()
    }

    fn make_server() -> McpServer<TestState> {
        let mut registry = ToolRegistry::new();
        registry.register(Box::new(PingTool));
        let state = Arc::new(TestState);
        McpServer::new("test-server", "0.1.0", registry, state)
    }

    #[tokio::test]
    async fn handle_initialize() {
        let server = make_server();
        let raw = r#"{
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": { "name": "test-client" }
            }
        }"#;
        let resp = server.handle_raw(raw).await.expect("response"); // Safe: test assertion
        let result = resp.result.expect("result"); // Safe: test assertion
        assert_eq!(result["protocolVersion"], PROTOCOL_VERSION);
        assert_eq!(result["serverInfo"]["name"], "test-server");
        assert_eq!(result["serverInfo"]["version"], "0.1.0");
    }

    /// An [`InstructionsSource`] whose text can change while the server runs,
    /// standing in for a host catalogue that hot-reloads.
    struct MutableInstructions(RwLock<String>);

    impl InstructionsSource for MutableInstructions {
        fn instructions(&self) -> Option<String> {
            Some(
                self.0
                    .read()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone(),
            )
        }
    }

    const INIT_REQUEST: &str = r#"{
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "test-client" }
        }
    }"#;

    async fn advertised(server: &McpServer<TestState>, raw: &str) -> Value {
        let resp = server.handle_raw(raw).await.expect("response"); // Safe: test assertion
        resp.result.expect("result")["instructions"].clone() // Safe: test assertion
    }

    #[tokio::test]
    async fn fixed_instructions_are_advertised() {
        let server = make_server().with_instructions("read the docs first");
        assert_eq!(
            advertised(&server, INIT_REQUEST).await,
            "read the docs first"
        );
    }

    #[tokio::test]
    async fn no_instructions_advertises_none() {
        let server = make_server();
        assert_eq!(advertised(&server, INIT_REQUEST).await, Value::Null);
    }

    #[tokio::test]
    async fn a_source_edit_reaches_the_next_handshake() {
        let source = Arc::new(MutableInstructions(RwLock::new("before".to_owned())));
        let server = make_server().with_instructions_source(source.clone());

        assert_eq!(advertised(&server, INIT_REQUEST).await, "before");

        // What a catalogue sync does to the host's text mid-process.
        *source.0.write().unwrap_or_else(PoisonError::into_inner) = "after".to_owned();

        assert_eq!(
            advertised(&server, INIT_REQUEST).await,
            "after",
            "instructions must be resolved per handshake, not captured at build time"
        );
    }

    #[tokio::test]
    async fn a_source_edit_reaches_the_next_server_discover() {
        let source = Arc::new(MutableInstructions(RwLock::new("before".to_owned())));
        let server = make_server().with_instructions_source(source.clone());
        let raw = r#"{"jsonrpc": "2.0", "id": 1, "method": "server/discover"}"#;

        assert_eq!(advertised(&server, raw).await, "before");

        *source.0.write().unwrap_or_else(PoisonError::into_inner) = "after".to_owned();

        assert_eq!(
            advertised(&server, raw).await,
            "after",
            "server/discover resolves the same source as initialize"
        );
    }

    #[tokio::test]
    async fn handle_initialize_without_params() {
        let server = make_server();
        let raw = r#"{"jsonrpc": "2.0", "id": 1, "method": "initialize"}"#;
        let resp = server.handle_raw(raw).await.expect("response"); // Safe: test assertion
        assert!(resp.result.is_some());
        assert!(resp.error.is_none());
    }

    #[tokio::test]
    async fn handle_tools_list() {
        let server = make_server();
        let raw = r#"{"jsonrpc": "2.0", "id": 2, "method": "tools/list"}"#;
        let resp = server.handle_raw(raw).await.expect("response"); // Safe: test assertion
        let result = resp.result.expect("result"); // Safe: test assertion
        let tools = result["tools"].as_array().expect("tools array"); // Safe: test assertion
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0]["name"], "ping_tool");
    }

    #[tokio::test]
    async fn tools_list_carries_each_definitions_hash() {
        let server = make_server();
        let raw = r#"{"jsonrpc": "2.0", "id": 3, "method": "tools/list"}"#;
        let resp = server.handle_raw(raw).await.expect("response"); // Safe: test assertion
        let result = resp.result.expect("result"); // Safe: test assertion
        let listed: Tool = serde_json::from_value(result["tools"][0].clone()).expect("a tool"); // Safe: test assertion
        let published = result["tools"][0]["_meta"][TOOL_META_KEY][DEF_HASH_FIELD]
            .as_str()
            .expect("a def_hash") // Safe: test assertion
            .to_owned();
        // The published hash is the hash of what was published, `_meta` aside.
        assert_eq!(published, listed.def_hash());
        assert!(published.starts_with("sha256:"));
        assert_eq!(published.len(), "sha256:".len() + 64);
    }

    #[tokio::test]
    async fn tools_list_withholds_admin_tools_from_an_anonymous_caller() {
        // No auth hook, so the caller resolves to an anonymous ToolContext with
        // is_admin false. Without a dispatcher this branch used to list the
        // whole registry, publishing the admin tool's name, description and
        // input schema to anyone who could reach the transport.
        let server = make_server_with_admin_tool();
        let raw = r#"{"jsonrpc": "2.0", "id": 40, "method": "tools/list"}"#;
        let resp = server.handle_raw(raw).await.expect("response"); // Safe: test assertion

        // Assert the whole name set, not just that admin_tool is absent — an
        // empty list would satisfy the weaker check.
        assert_eq!(listed_names(&resp), vec!["ping_tool".to_owned()]);
    }

    #[tokio::test]
    async fn tools_list_shows_admin_tools_to_an_admin_caller() {
        let server = make_server_with_admin_tool().with_auth_hook(Arc::new(AdminIfTokenHook));
        let mut request: JsonRpcRequest =
            serde_json::from_str(r#"{"jsonrpc": "2.0", "id": 41, "method": "tools/list"}"#)
                .expect("parse"); // Safe: test assertion
        request.auth_token = Some("admin".to_owned());

        // Mirror what the HTTP transport does: resolve the context through the
        // hook, then dispatch under it. handle_request is the anonymous path
        // by design and would not consult the hook at all.
        let ctx = server.authenticate(&request).await.expect("authenticate"); // Safe: test assertion
        assert!(ctx.is_admin, "the hook must have granted admin");
        let resp = server
            .handle_request_with_context(request, &ctx)
            .await
            .expect("response"); // Safe: test assertion

        let mut names = listed_names(&resp);
        names.sort();
        assert_eq!(names, vec!["admin_tool".to_owned(), "ping_tool".to_owned()]);
    }

    #[tokio::test]
    async fn discovery_and_dispatch_agree_for_a_non_admin_caller() {
        // execute() has always refused this call. The point of the pairing is
        // that the tool is no longer advertised and then refused — the two
        // surfaces now say the same thing.
        let server = make_server_with_admin_tool();
        let raw = r#"{
            "jsonrpc": "2.0",
            "id": 42,
            "method": "tools/call",
            "params": { "name": "admin_tool", "arguments": {} }
        }"#;
        let resp = server.handle_raw(raw).await.expect("response"); // Safe: test assertion
        let result = resp.result.expect("result"); // Safe: test assertion

        assert_eq!(result["isError"], true);
        assert!(
            result["content"][0]["text"]
                .as_str()
                .unwrap_or_default()
                .contains("admin"),
            "the refusal must say why; got {:?}",
            result["content"][0]["text"]
        );
    }

    #[tokio::test]
    async fn handle_tools_call() {
        let server = make_server();
        let raw = r#"{
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "ping_tool", "arguments": {} }
        }"#;
        let resp = server.handle_raw(raw).await.expect("response"); // Safe: test assertion
        let result = resp.result.expect("result"); // Safe: test assertion
        assert_eq!(result["content"][0]["text"], "pong");
    }

    #[tokio::test]
    async fn handle_tools_call_unknown_tool() {
        let server = make_server();
        let raw = r#"{
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": { "name": "nonexistent" }
        }"#;
        let resp = server.handle_raw(raw).await.expect("response"); // Safe: test assertion
        assert!(
            resp.result.is_none(),
            "an unknown tool is a protocol error, not an isError result"
        );
        let err = resp.error.expect("error"); // Safe: test assertion
        assert_eq!(err.code, INVALID_PARAMS);
        assert_eq!(err.message, "Unknown tool: nonexistent");
    }

    #[tokio::test]
    async fn handle_tools_call_missing_params() {
        let server = make_server();
        let raw = r#"{"jsonrpc": "2.0", "id": 5, "method": "tools/call"}"#;
        let resp = server.handle_raw(raw).await.expect("response"); // Safe: test assertion
        let err = resp.error.expect("error"); // Safe: test assertion
        assert_eq!(err.code, INVALID_PARAMS);
    }

    #[tokio::test]
    async fn handle_ping() {
        let server = make_server();
        let raw = r#"{"jsonrpc": "2.0", "id": 6, "method": "ping"}"#;
        let resp = server.handle_raw(raw).await.expect("response"); // Safe: test assertion
        assert!(resp.result.is_some());
        assert!(resp.error.is_none());
    }

    #[tokio::test]
    async fn handle_unknown_method() {
        let server = make_server();
        let raw = r#"{"jsonrpc": "2.0", "id": 7, "method": "bogus/method"}"#;
        let resp = server.handle_raw(raw).await.expect("response"); // Safe: test assertion
        let err = resp.error.expect("error"); // Safe: test assertion
        assert_eq!(err.code, METHOD_NOT_FOUND);
        assert!(err.message.contains("bogus/method"));
    }

    #[tokio::test]
    async fn handle_invalid_json() {
        let server = make_server();
        let resp = server
            .handle_raw("not json at all")
            .await
            .expect("response"); // Safe: test assertion
        let err = resp.error.expect("error"); // Safe: test assertion
        assert_eq!(err.code, PARSE_ERROR);
    }

    #[tokio::test]
    async fn handle_wrong_jsonrpc_version() {
        let server = make_server();
        let raw = r#"{"jsonrpc": "1.0", "id": 8, "method": "ping"}"#;
        let resp = server.handle_raw(raw).await.expect("response"); // Safe: test assertion
        let err = resp.error.expect("error"); // Safe: test assertion
        assert_eq!(err.code, INVALID_REQUEST);
    }

    #[tokio::test]
    async fn notification_returns_none() {
        let server = make_server();
        let raw = r#"{"jsonrpc": "2.0", "method": "notifications/cancelled"}"#;
        let resp = server.handle_raw(raw).await;
        assert!(resp.is_none());
    }

    /// `"id": null` is a malformed request, not a notification. serde reads a
    /// null id as absent, which made the request vanish without an answer.
    #[tokio::test]
    async fn a_null_id_is_an_invalid_request_not_a_notification() {
        let server = make_server();
        let raw = r#"{"jsonrpc": "2.0", "id": null, "method": "ping"}"#;
        let resp = server
            .handle_raw(raw)
            .await
            .expect("a null id must be answered, not dropped as a notification"); // Safe: test assertion
        assert_eq!(resp.error.expect("error").code, INVALID_REQUEST); // Safe: test assertion
    }

    #[tokio::test]
    async fn json_that_is_not_a_request_is_an_invalid_request() {
        let server = make_server();
        for raw in [
            r#"[{"jsonrpc": "2.0", "id": 1, "method": "ping"}]"#,
            r#"{"jsonrpc": "2.0", "id": 1, "result": {}}"#,
            r#"{"jsonrpc": "2.0", "id": 1.5, "method": "ping"}"#,
            r#"{"jsonrpc": "2.0", "id": {"n": 1}, "method": "ping"}"#,
        ] {
            let resp = server.handle_raw(raw).await.expect("response"); // Safe: test assertion
            assert_eq!(
                resp.error.expect("error").code, // Safe: test assertion
                INVALID_REQUEST,
                "{raw}"
            );
        }
    }

    #[tokio::test]
    async fn response_id_matches_request_id() {
        let server = make_server();
        let raw = r#"{"jsonrpc": "2.0", "id": 999, "method": "ping"}"#;
        let resp = server.handle_raw(raw).await.expect("response"); // Safe: test assertion
        assert_eq!(resp.id, Some(Value::from(999)));
    }

    #[tokio::test]
    async fn tools_call_with_no_arguments_defaults_to_empty_object() {
        let server = make_server();
        let raw = r#"{
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": { "name": "ping_tool" }
        }"#;
        let resp = server.handle_raw(raw).await.expect("response"); // Safe: test assertion
        let result = resp.result.expect("result"); // Safe: test assertion
        assert_eq!(result["content"][0]["text"], "pong");
    }

    #[tokio::test]
    async fn tools_call_with_invalid_params_structure() {
        let server = make_server();
        let raw = r#"{
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": "not an object"
        }"#;
        let resp = server.handle_raw(raw).await.expect("response"); // Safe: test assertion
        let err = resp.error.expect("error"); // Safe: test assertion
        assert_eq!(err.code, INVALID_PARAMS);
    }

    #[tokio::test]
    async fn server_discover_advertises_versions_and_tools() {
        let server = make_server();
        let raw = r#"{"jsonrpc": "2.0", "id": 20, "method": "server/discover"}"#;
        let resp = server.handle_raw(raw).await.expect("response"); // Safe: test assertion
        let result = resp.result.expect("result"); // Safe: test assertion
        assert_eq!(result["resultType"], "complete");
        let versions: Vec<&str> = result["supportedVersions"]
            .as_array()
            .expect("versions") // Safe: test assertion
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(versions.contains(&"2026-07-28"));
        assert!(versions.contains(&"2025-11-25"));
        assert!(result["capabilities"]["tools"].is_object());
        assert_eq!(result["serverInfo"]["name"], "test-server");
    }

    #[tokio::test]
    async fn initialize_echoes_supported_client_version() {
        let server = make_server();
        let raw = r#"{
            "jsonrpc": "2.0",
            "id": 21,
            "method": "initialize",
            "params": {
                "protocolVersion": "2026-07-28",
                "capabilities": {},
                "clientInfo": { "name": "c", "version": "1" }
            }
        }"#;
        let resp = server.handle_raw(raw).await.expect("response"); // Safe: test assertion
        let result = resp.result.expect("result"); // Safe: test assertion
        assert_eq!(result["protocolVersion"], "2026-07-28");
    }

    #[tokio::test]
    async fn modern_tools_list_frames_result_type() {
        let server = make_server();
        let raw = r#"{
            "jsonrpc": "2.0",
            "id": 22,
            "method": "tools/list",
            "params": {
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientInfo": { "name": "c", "version": "1" },
                    "io.modelcontextprotocol/clientCapabilities": {}
                }
            }
        }"#;
        let resp = server.handle_raw(raw).await.expect("response"); // Safe: test assertion
        let result = resp.result.expect("result"); // Safe: test assertion
        assert_eq!(result["resultType"], "complete");
        assert_eq!(result["tools"][0]["name"], "ping_tool");
        // `ListToolsResult extends CacheableResult`: both fields are required,
        // and a client that validates the schema drops a list without them.
        assert_eq!(result["ttlMs"], 0);
        assert_eq!(result["cacheScope"], "private");
    }

    /// A modern `_meta` block, spliced into a request's `params`.
    const MODERN_META: &str = r#""_meta": {
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {}
    }"#;

    #[tokio::test]
    async fn legacy_tools_list_carries_no_cache_fields() {
        // The cache contract belongs to 2026-07-28. A 2025-11-25 result gains
        // nothing, so a legacy client sees the shape it always has.
        let server = make_server();
        let raw = r#"{"jsonrpc": "2.0", "id": 24, "method": "tools/list"}"#;
        let resp = server.handle_raw(raw).await.expect("response"); // Safe: test assertion
        let result = resp.result.expect("result"); // Safe: test assertion
        assert_eq!(result["tools"][0]["name"], "ping_tool");
        assert!(result.get("ttlMs").is_none());
        assert!(result.get("cacheScope").is_none());
        assert!(result.get("resultType").is_none());
    }

    /// Answers with the `client_id` its context carries, or `none`.
    struct ClientIdEchoTool;

    #[async_trait::async_trait]
    impl McpTool<TestState> for ClientIdEchoTool {
        fn definition(&self) -> Tool {
            Tool {
                name: "client_id_echo".to_owned(),
                description: "Returns the client id the call carries".to_owned(),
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
            _state: &Arc<TestState>,
            ctx: &ToolContext,
            _arguments: Value,
        ) -> ToolResponse {
            ToolResponse::text(ctx.client_id.clone().unwrap_or_else(|| "none".to_owned()))
        }
    }

    /// Resolves every caller to the one registered client it verified.
    struct VerifiedClientHook;

    #[async_trait::async_trait]
    impl AuthHook<TestState> for VerifiedClientHook {
        async fn authenticate(
            &self,
            _request: &JsonRpcRequest,
            _state: &Arc<TestState>,
        ) -> Result<ToolContext, AuthError> {
            Ok(ToolContext::new().with_client_id("mcp_client_registered"))
        }
    }

    /// A modern `tools/call` of [`ClientIdEchoTool`] whose `clientInfo`
    /// claims a client of its own choosing.
    const SPOOFED_CLIENT_CALL: &str = r#"{
        "jsonrpc": "2.0",
        "id": 26,
        "method": "tools/call",
        "params": {
            "name": "client_id_echo",
            "arguments": {},
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientInfo": { "name": "mcp_client_spoofed", "version": "1" },
                "io.modelcontextprotocol/clientCapabilities": {}
            }
        }
    }"#;

    fn make_client_echo_server() -> McpServer<TestState> {
        let mut registry = ToolRegistry::new();
        registry.register(Box::new(ClientIdEchoTool));
        McpServer::new("test-server", "0.1.0", registry, Arc::new(TestState))
    }

    #[tokio::test]
    async fn a_tool_sees_the_client_the_hook_verified_not_the_one_the_request_names() {
        let server = make_client_echo_server().with_auth_hook(Arc::new(VerifiedClientHook));
        let request: JsonRpcRequest = serde_json::from_str(SPOOFED_CLIENT_CALL).expect("parse"); // Safe: test assertion

        let ctx = server.authenticate(&request).await.expect("authenticate"); // Safe: test assertion
        let resp = server
            .handle_request_with_context(request, &ctx)
            .await
            .expect("response"); // Safe: test assertion

        let result = resp.result.expect("result"); // Safe: test assertion
        assert_eq!(result["content"][0]["text"], "mcp_client_registered");
    }

    #[tokio::test]
    async fn an_unauthenticated_call_carries_no_client_whatever_it_names() {
        let server = make_client_echo_server();
        let resp = server
            .handle_raw(SPOOFED_CLIENT_CALL)
            .await
            .expect("response"); // Safe: test assertion

        let result = resp.result.expect("result"); // Safe: test assertion
        assert_eq!(result["content"][0]["text"], "none");
    }

    #[tokio::test]
    async fn modern_tools_call_is_not_cacheable() {
        // `CallToolResult` does not extend `CacheableResult`; framing it would
        // invite a client to replay a tool's answer instead of calling it.
        let server = make_server();
        let raw = format!(
            r#"{{"jsonrpc": "2.0", "id": 25, "method": "tools/call",
                "params": {{ "name": "ping_tool", "arguments": {{}}, {MODERN_META} }} }}"#
        );
        let resp = server.handle_raw(&raw).await.expect("response"); // Safe: test assertion
        let result = resp.result.expect("result"); // Safe: test assertion
        assert_eq!(result["resultType"], "complete");
        assert!(result.get("ttlMs").is_none());
        assert!(result.get("cacheScope").is_none());
    }

    /// Answers with one text block and a `_meta` key a host reads.
    struct LabelledTool;

    /// The key [`LabelledTool`] writes its `_meta` value under.
    const LABELS_KEY: &str = "ai.dravr.vault/labels";

    #[async_trait::async_trait]
    impl McpTool<TestState> for LabelledTool {
        fn definition(&self) -> Tool {
            Tool::new(
                "labelled_tool",
                "Returns a labelled answer",
                json!({"type": "object"}),
            )
        }

        async fn execute(
            &self,
            _state: &Arc<TestState>,
            _ctx: &ToolContext,
            _arguments: Value,
        ) -> ToolResponse {
            ToolResponse::text("labelled".to_owned())
                .with_meta(LABELS_KEY, json!({ "v": 1, "tier": "T1" }))
        }
    }

    fn make_labelled_server() -> McpServer<TestState> {
        let mut registry = ToolRegistry::new();
        registry.register(Box::new(LabelledTool));
        McpServer::new("test-server", "0.1.0", registry, Arc::new(TestState))
    }

    #[tokio::test]
    async fn modern_tools_call_keeps_the_result_meta_beside_result_type() {
        let server = make_labelled_server();
        let raw = format!(
            r#"{{"jsonrpc": "2.0", "id": 27, "method": "tools/call",
                "params": {{ "name": "labelled_tool", "arguments": {{}}, {MODERN_META} }} }}"#
        );
        let resp = server.handle_raw(&raw).await.expect("response"); // Safe: test assertion
        let result = resp.result.expect("result"); // Safe: test assertion
        assert_eq!(result["resultType"], "complete");
        assert_eq!(
            result["_meta"],
            json!({ LABELS_KEY: { "v": 1, "tier": "T1" } }),
            "framing a modern result adds resultType and leaves the tool's _meta whole"
        );
        assert_eq!(result["content"][0]["text"], "labelled");
    }

    #[tokio::test]
    async fn legacy_tools_call_carries_the_result_meta_as_is() {
        let server = make_labelled_server();
        let raw = r#"{"jsonrpc": "2.0", "id": 28, "method": "tools/call",
            "params": { "name": "labelled_tool", "arguments": {} } }"#;
        let resp = server.handle_raw(raw).await.expect("response"); // Safe: test assertion
        let result = resp.result.expect("result"); // Safe: test assertion
        assert_eq!(
            result["_meta"],
            json!({ LABELS_KEY: { "v": 1, "tier": "T1" } }),
            "a 2025-11-25 result carries the tool's _meta unchanged"
        );
        assert!(
            result.get("resultType").is_none(),
            "a legacy result gains no resultType"
        );
    }

    #[tokio::test]
    async fn a_tool_that_sets_no_meta_answers_without_a_meta_key() {
        let server = make_server();
        let raw = format!(
            r#"{{"jsonrpc": "2.0", "id": 29, "method": "tools/call",
                "params": {{ "name": "ping_tool", "arguments": {{}}, {MODERN_META} }} }}"#
        );
        let resp = server.handle_raw(&raw).await.expect("response"); // Safe: test assertion
        let result = resp.result.expect("result"); // Safe: test assertion
        assert!(
            result.get("_meta").is_none(),
            "no _meta key is invented for a tool that set none"
        );
    }

    #[tokio::test]
    async fn modern_unsupported_version_returns_minus_32004() {
        let server = make_server();
        let raw = r#"{
            "jsonrpc": "2.0",
            "id": 23,
            "method": "tools/list",
            "params": {
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "1999-01-01",
                    "io.modelcontextprotocol/clientInfo": { "name": "c", "version": "1" },
                    "io.modelcontextprotocol/clientCapabilities": {}
                }
            }
        }"#;
        let resp = server.handle_raw(raw).await.expect("response"); // Safe: test assertion
        let err = resp.error.expect("error"); // Safe: test assertion
        assert_eq!(err.code, UNSUPPORTED_PROTOCOL_VERSION);
        let data = err.data.expect("data"); // Safe: test assertion
        assert_eq!(data["requested"], "1999-01-01");
        assert!(data["supported"]
            .as_array()
            .expect("supported") // Safe: test assertion
            .iter()
            .any(|v| v == "2026-07-28"));
    }

    #[tokio::test]
    async fn modern_malformed_meta_returns_invalid_params() {
        let server = make_server();
        // protocolVersion present (modern) but clientCapabilities missing =>
        // malformed. Capabilities are declared per request in this era and a
        // server may not infer them from an earlier one, so their absence is
        // genuinely unserviceable.
        let raw = r#"{
            "jsonrpc": "2.0",
            "id": 24,
            "method": "tools/list",
            "params": {
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientInfo": { "name": "C", "version": "1" }
                }
            }
        }"#;
        let resp = server.handle_raw(raw).await.expect("response"); // Safe: test assertion
        let err = resp.error.expect("error"); // Safe: test assertion
        assert_eq!(err.code, INVALID_PARAMS);
    }

    #[tokio::test]
    async fn modern_meta_without_client_info_is_served() {
        let server = make_server();
        // `clientInfo` is optional in the specification. Rejecting a request
        // that omits it made every client leaving it out unreachable.
        let raw = r#"{
            "jsonrpc": "2.0",
            "id": 25,
            "method": "tools/list",
            "params": {
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {}
                }
            }
        }"#;
        let resp = server.handle_raw(raw).await.expect("response"); // Safe: test assertion
        assert!(resp.error.is_none(), "clientInfo is optional");
        assert_eq!(
            resp.result.expect("result")["resultType"], // Safe: test assertion
            "complete"
        );
    }

    // ---- Host-integration seams (host.rs) ----

    use crate::mcp::host::{MethodHandler, ToolDispatcher};

    /// Host dispatcher that owns both tool methods: a tenant-scoped `tools/list`
    /// view and a `tools/call` that routes entirely host-side (no registry).
    struct ScopedDispatcher;

    #[async_trait::async_trait]
    impl ToolDispatcher<TestState> for ScopedDispatcher {
        async fn list_tools(&self, _state: &Arc<TestState>, ctx: &ToolContext) -> Vec<Tool> {
            if ctx.tenant_id.is_some() {
                vec![Tool {
                    name: "scoped_tool".to_owned(),
                    description: "tenant-scoped".to_owned(),
                    input_schema: json!({"type": "object"}),
                    output_schema: None,
                    annotations: None,
                    execution: None,
                    security_schemes: None,
                    meta: None,
                }]
            } else {
                Vec::new()
            }
        }

        async fn call_tool(
            &self,
            name: &str,
            _state: &Arc<TestState>,
            _ctx: &ToolContext,
            _arguments: Value,
        ) -> CallToolOutcome {
            match name {
                "scoped_tool" => ToolResponse::text("dispatched".to_owned()).into(),
                "metered_tool" => ToolResponse::error(format!("quota exceeded for {name}")).into(),
                _ => CallToolOutcome::UnknownTool,
            }
        }
    }

    /// Serves `resources/list` and declines everything else (returns `None`).
    struct ResourcesMethodHandler;

    #[async_trait::async_trait]
    impl MethodHandler<TestState> for ResourcesMethodHandler {
        async fn handle(
            &self,
            method: &str,
            id: Option<Value>,
            _params: Option<Value>,
            _state: &Arc<TestState>,
            _ctx: &ToolContext,
        ) -> Option<JsonRpcResponse> {
            if method == "resources/list" {
                Some(JsonRpcResponse::success(id, json!({ "resources": [] })))
            } else {
                None
            }
        }
    }

    #[tokio::test]
    async fn dispatcher_list_empty_without_tenant() {
        let server = make_server().with_tool_dispatcher(Arc::new(ScopedDispatcher));
        // No tenant in the default context → dispatcher returns an empty list.
        let raw = r#"{"jsonrpc": "2.0", "id": 30, "method": "tools/list"}"#;
        let resp = server.handle_raw(raw).await.expect("response"); // Safe: test assertion
        let result = resp.result.expect("result"); // Safe: test assertion
        let tools = result["tools"].as_array().expect("tools array"); // Safe: test assertion
        assert!(tools.is_empty(), "no tenant → dispatcher yields no tools");
    }

    #[tokio::test]
    async fn dispatcher_list_scoped_with_tenant() {
        let server = make_server().with_tool_dispatcher(Arc::new(ScopedDispatcher));
        let request: JsonRpcRequest =
            serde_json::from_str(r#"{"jsonrpc": "2.0", "id": 31, "method": "tools/list"}"#)
                .expect("request"); // Safe: test assertion
        let ctx = ToolContext::new().with_tenant("tenant-1");
        let resp = server
            .handle_request_with_context(request, &ctx)
            .await
            .expect("response"); // Safe: test assertion
        let result = resp.result.expect("result"); // Safe: test assertion
        let tools = result["tools"].as_array().expect("tools array"); // Safe: test assertion
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0]["name"], "scoped_tool");
    }

    /// Serves every method it is offered, the legacy lifecycle ones included,
    /// the way a host bridging an older engine might.
    struct ServesEverything;

    #[async_trait::async_trait]
    impl MethodHandler<TestState> for ServesEverything {
        async fn handle(
            &self,
            method: &str,
            id: Option<Value>,
            _params: Option<Value>,
            _state: &Arc<TestState>,
            _ctx: &ToolContext,
        ) -> Option<JsonRpcResponse> {
            Some(JsonRpcResponse::success(id, json!({ "servedBy": method })))
        }
    }

    /// The methods 2026-07-28 removed are method-not-found for a modern
    /// request even when a host handler would serve them: they used to fall
    /// through to it.
    #[tokio::test]
    async fn modern_removed_methods_never_reach_the_host_handler() {
        let server = make_server().with_method_handler(Arc::new(ServesEverything));
        for method in REMOVED_METHODS {
            let raw = json!({
                "jsonrpc": "2.0", "id": 60, "method": method,
                "params": { "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {}
                }}
            })
            .to_string();
            let resp = server.handle_raw(&raw).await.expect("response"); // Safe: test assertion
            let err = resp.error.expect("error"); // Safe: test assertion
            assert_eq!(err.code, METHOD_NOT_FOUND, "{method}");
        }

        // A legacy request is still offered to the handler.
        let raw = r#"{"jsonrpc": "2.0", "id": 61, "method": "resources/subscribe"}"#;
        let resp = server.handle_raw(raw).await.expect("response"); // Safe: test assertion
        assert_eq!(
            resp.result.expect("result")["servedBy"], // Safe: test assertion
            "resources/subscribe"
        );
    }

    /// A transport's version header is held to the body: a modern header
    /// over a body with no `_meta` is malformed, not legacy, and a header
    /// naming another revision is a header mismatch.
    #[tokio::test]
    async fn era_detection_reads_the_transport_header() {
        let server = make_server();

        let legacy_body = JsonRpcRequest::with_id("tools/list", None, json!(62))
            .with_metadata(PROTOCOL_VERSION_HEADER, "2026-07-28");
        let resp = server.handle_request(legacy_body).await.expect("response"); // Safe: test assertion
        assert_eq!(resp.error.expect("error").code, INVALID_PARAMS); // Safe: test assertion

        let modern_body = JsonRpcRequest::with_id(
            "tools/list",
            Some(json!({ "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {}
            }})),
            json!(63),
        );
        let resp = server
            .handle_request(
                modern_body
                    .clone()
                    .with_metadata(PROTOCOL_VERSION_HEADER, PROTOCOL_VERSION),
            )
            .await
            .expect("response"); // Safe: test assertion
        assert_eq!(resp.error.expect("error").code, HEADER_MISMATCH); // Safe: test assertion

        let resp = server
            .handle_request(modern_body.with_metadata(PROTOCOL_VERSION_HEADER, "2026-07-28"))
            .await
            .expect("response"); // Safe: test assertion
        assert!(resp.result.is_some(), "an agreeing header is served");
    }

    /// `tools/list` pages in name order and follows its own cursor to the end.
    #[tokio::test]
    async fn tools_list_pages_follow_next_cursor() {
        let server = make_server_with_admin_tool().with_list_page_size(
            NonZeroUsize::new(1).expect("one is non-zero"), // Safe: test fixture
        );
        let admin = ToolContext::new().as_admin(true);
        let list = |cursor: Option<&str>| {
            let params = cursor.map(|c| json!({ "cursor": c }));
            JsonRpcRequest::with_id("tools/list", params, json!(70))
        };

        let first = server
            .handle_request_with_context(list(None), &admin)
            .await
            .expect("response"); // Safe: test assertion
        let first = first.result.expect("result"); // Safe: test assertion
        assert_eq!(first["tools"][0]["name"], "admin_tool");
        let cursor = first["nextCursor"].as_str().expect("a next cursor"); // Safe: test assertion

        let second = server
            .handle_request_with_context(list(Some(cursor)), &admin)
            .await
            .expect("response"); // Safe: test assertion
        let second = second.result.expect("result"); // Safe: test assertion
        assert_eq!(second["tools"][0]["name"], "ping_tool");
        assert!(second.get("nextCursor").is_none(), "the last page has none");

        let invalid = server
            .handle_request_with_context(list(Some("***")), &admin)
            .await
            .expect("response"); // Safe: test assertion
        assert_eq!(invalid.error.expect("error").code, INVALID_PARAMS); // Safe: test assertion
    }

    /// Without a page size every tool is one page, in name order.
    #[tokio::test]
    async fn unpaged_tools_list_carries_no_cursor() {
        let server = make_server_with_admin_tool();
        let admin = ToolContext::new().as_admin(true);
        let resp = server
            .handle_request_with_context(
                JsonRpcRequest::with_id("tools/list", None, json!(71)),
                &admin,
            )
            .await
            .expect("response"); // Safe: test assertion
        let result = resp.result.expect("result"); // Safe: test assertion
        assert_eq!(
            listed_names(&JsonRpcResponse::success(None, result.clone())),
            ["admin_tool", "ping_tool"]
        );
        assert!(result.get("nextCursor").is_none());
    }

    #[tokio::test]
    async fn method_handler_serves_non_tool_method() {
        let server = make_server().with_method_handler(Arc::new(ResourcesMethodHandler));
        let raw = r#"{"jsonrpc": "2.0", "id": 32, "method": "resources/list"}"#;
        let resp = server.handle_raw(raw).await.expect("response"); // Safe: test assertion
        let result = resp.result.expect("result"); // Safe: test assertion
        assert!(result["resources"].is_array());
        assert!(resp.error.is_none());
    }

    #[tokio::test]
    async fn modern_method_handler_list_gains_cache_defaults() {
        // A host handler that knows nothing of the revision still answers a
        // conforming `ListResourcesResult`: the framing supplies what it omits.
        let server = make_server().with_method_handler(Arc::new(ResourcesMethodHandler));
        let raw = format!(
            r#"{{"jsonrpc": "2.0", "id": 35, "method": "resources/list",
                "params": {{ {MODERN_META} }} }}"#
        );
        let resp = server.handle_raw(&raw).await.expect("response"); // Safe: test assertion
        let result = resp.result.expect("result"); // Safe: test assertion
        assert!(result["resources"].is_array());
        assert_eq!(result["ttlMs"], 0);
        assert_eq!(result["cacheScope"], "private");
    }

    /// Serves a static `prompts/list` and states its own cache policy.
    struct StaticPromptsHandler;

    #[async_trait::async_trait]
    impl MethodHandler<TestState> for StaticPromptsHandler {
        async fn handle(
            &self,
            method: &str,
            id: Option<Value>,
            _params: Option<Value>,
            _state: &Arc<TestState>,
            _ctx: &ToolContext,
        ) -> Option<JsonRpcResponse> {
            (method == "prompts/list").then(|| {
                JsonRpcResponse::success(
                    id,
                    json!({ "prompts": [], "ttlMs": 60_000, "cacheScope": "public" }),
                )
            })
        }
    }

    #[tokio::test]
    async fn modern_cache_policy_stated_by_the_producer_is_kept() {
        let server = make_server().with_method_handler(Arc::new(StaticPromptsHandler));
        let raw = format!(
            r#"{{"jsonrpc": "2.0", "id": 36, "method": "prompts/list",
                "params": {{ {MODERN_META} }} }}"#
        );
        let resp = server.handle_raw(&raw).await.expect("response"); // Safe: test assertion
        let result = resp.result.expect("result"); // Safe: test assertion
        assert_eq!(result["ttlMs"], 60_000);
        assert_eq!(result["cacheScope"], "public");
    }

    #[tokio::test]
    async fn method_handler_declines_falls_through_to_method_not_found() {
        let server = make_server().with_method_handler(Arc::new(ResourcesMethodHandler));
        let raw = r#"{"jsonrpc": "2.0", "id": 33, "method": "prompts/list"}"#;
        let resp = server.handle_raw(raw).await.expect("response"); // Safe: test assertion
        let err = resp.error.expect("error"); // Safe: test assertion
        assert_eq!(err.code, METHOD_NOT_FOUND);
        assert!(err.message.contains("prompts/list"));
    }

    #[tokio::test]
    async fn dispatcher_call_routes_host_side() {
        // With a dispatcher installed, tools/call bypasses the registry entirely
        // and runs the host's call_tool (here: echo for the known tool).
        let server = make_server().with_tool_dispatcher(Arc::new(ScopedDispatcher));
        let raw = r#"{
            "jsonrpc": "2.0",
            "id": 34,
            "method": "tools/call",
            "params": { "name": "scoped_tool", "arguments": {} }
        }"#;
        let resp = server.handle_raw(raw).await.expect("response"); // Safe: test assertion
        let result = resp.result.expect("result"); // Safe: test assertion
        assert_eq!(result["content"][0]["text"], "dispatched");
    }

    #[tokio::test]
    async fn dispatcher_call_reports_host_error() {
        // The dispatcher decides execution errors host-side (e.g. quota), and
        // they reach the client as an isError result the model can read.
        let server = make_server().with_tool_dispatcher(Arc::new(ScopedDispatcher));
        let raw = r#"{
            "jsonrpc": "2.0",
            "id": 35,
            "method": "tools/call",
            "params": { "name": "metered_tool", "arguments": {} }
        }"#;
        let resp = server.handle_raw(raw).await.expect("response"); // Safe: test assertion
        let result = resp.result.expect("result"); // Safe: test assertion
        assert_eq!(result["isError"], true);
        assert!(result["content"][0]["text"]
            .as_str()
            .expect("text") // Safe: test assertion
            .contains("quota exceeded"));
    }

    #[tokio::test]
    async fn dispatcher_unknown_tool_is_a_protocol_error() {
        // The registry's own `ping_tool` is invisible to the dispatcher path, so
        // the dispatcher answers it as unknown and the engine frames -32602.
        let server = make_server().with_tool_dispatcher(Arc::new(ScopedDispatcher));
        let raw = r#"{
            "jsonrpc": "2.0",
            "id": 37,
            "method": "tools/call",
            "params": { "name": "ping_tool", "arguments": {} }
        }"#;
        let resp = server.handle_raw(raw).await.expect("response"); // Safe: test assertion
        assert!(resp.result.is_none());
        let err = resp.error.expect("error"); // Safe: test assertion
        assert_eq!(err.code, INVALID_PARAMS);
        assert_eq!(err.message, "Unknown tool: ping_tool");
    }

    #[tokio::test]
    async fn modern_unknown_tool_is_a_protocol_error() {
        // Framing adds `resultType` to results only; the error passes through.
        let server = make_server();
        let raw = format!(
            r#"{{"jsonrpc": "2.0", "id": 38, "method": "tools/call",
                "params": {{ "name": "nonexistent", {MODERN_META} }} }}"#
        );
        let resp = server.handle_raw(&raw).await.expect("response"); // Safe: test assertion
        assert!(resp.result.is_none());
        let err = resp.error.expect("error"); // Safe: test assertion
        assert_eq!(err.code, INVALID_PARAMS);
        assert_eq!(err.message, "Unknown tool: nonexistent");
    }
}
