# Changelog

## [9.5.0] — 2026-12-15

### Fixed

- fix(notifications): errors over a limit wait, none is dropped


## [9.4.0] — 2026-12-12

### Added

- feat(notify): a provider can turn away one line by its field values


## [9.3.0] — 2026-12-12

### Added

- feat(notify): lay Slack notices out as a labelled field grid


## [9.2.0] — 2026-12-11

### Added

- feat(mcp): per-tool securitySchemes on Tool


## [9.1.0] — 2026-12-09

### Added

- feat(resend): list a team's contacts, or one segment's, page by page


## [9.0.0] — 2026-12-08

### Added

- feat(dates)!: drop the sqlx 0.8 codecs and their SQLite advisory


## [8.9.0] — 2026-12-08

### Added

- feat(resend): contact topics and the contact.topics.updated event


## [8.8.0] — 2026-12-08

### Added

- feat(apns): Apple .p8 key, APNs provider client and FakeApns

### Fixed

- fix(deps): serde_json 1.0.157 clears three RUSTSEC advisories


## [8.7.0] — 2026-12-06

### Added

- feat(resend): contacts, broadcasts, email headers, webhook verification


## [8.6.0] — 2026-12-05

### Added

- feat(dates): sqlx 0.9 codecs behind sqlx09-sqlite and sqlx09-postgres

### Fixed

- fix(package): ship only the library, tests and licences to crates.io
- fix(deps): run cargo deny on every push and weekly
- fix(deps): clear the lockfile's fixable RUSTSEC advisories

### Other

- chore(phases): retire the armed testkit and log-ceilings entries


## [8.5.1] — 2026-12-03

### Fixed

- fix(license): ship the LICENSE-MIT and LICENSE-APACHE texts


## [8.5.0] — 2026-12-03

### Added

- feat(service-client): WebSocket TLS offers X25519MLKEM768 first


## [8.4.0] — 2026-11-30

### Added

- feat(mcp): export presented_credential for routes beside POST /mcp


## [8.3.0] — 2026-11-27

### Added

- feat(geo): polyline codec and great-circle distance from barrage


## [8.2.0] — 2026-11-26

### Added

- feat(dates,text): civil clock and accent folding from the platform


## [8.1.0] — 2026-11-25

### Added

- feat(dpop): DPoP proof verification, the DPoP scheme, PRM members


## [8.0.0] — 2026-11-24

### Added

- feat(iam)!: jsonwebtoken 12, on p256/p384 0.14 and rsa 0.10


## [7.4.0] — 2026-11-22

### Added

- feat(dates): Timestamp::trunc_subsecs cuts a fraction like chrono


## [7.3.0] — 2026-11-22

### Added

- feat(mcp): every tools/list definition carries its def_hash


## [7.2.0] — 2026-11-22

### Added

- feat(dates): offsets kept, checked patterns, the zone release


## [7.1.0] — 2026-11-20

### Added

- feat(dates): Zone::fixed, a zone at a constant offset from UTC
- feat(dates): Dravr-owned date types, with the engine private


## [7.0.0] — 2026-11-17

### Added

- feat(mcp)!: a tool result carries _meta


## [6.9.0] — 2026-11-17

### Added

- feat(notifications): SlackClient can be told its API origin


## [6.8.0] — 2026-11-12

### Added

- feat(service-client): connect_websocket under the service's ID token


## [6.7.0] — 2026-11-05

### Added

- feat(notifications): SlackClient opens a modal and uploads a file


## [6.6.0] — 2026-11-04

### Added

- feat(notifications): PostHog captures carry their time and a v7 uuid
- feat(notify): a NotifyLayer without Slack still captures analytics
- feat(mcp): shared key gate, caller auth, transport::run and serve_router

### Other

- revert(mcp): drop the unreleased shared scaffolding helpers
- test(it): close the interest and port races that flaked the it binary
- test(http-client): give the shadowed-host assert a message


## [6.5.0] — 2026-10-29

### Fixed

- fix(http-client): refuse allowlist entries that can never match


## [6.4.0] — 2026-10-29

### Added

- feat(http-client): path-prefixed HostAllowlist entries


## [6.3.0] — 2026-10-27

### Added

- feat(http-client): FetchPolicy::check_url for a URL another client calls
- feat(http-client): SSRF-guarded fetch with three policies

### Fixed

- fix(http-client): clamp guard caps instead of overflowing Instant

### Other

- build(cargo): declare rust-version, the fleet pin
- build: name optional-dependency features; add a CI OK gate


## [6.2.1] — 2026-10-23

### Other

- chore(cargo): add homepage and documentation links to crate metadata
- chore(build): bump .build to 520f637, the fleet Rust pin check


## [6.2.0] — 2026-10-20

### Added

- feat(secrets): URL passwords, and tagged or numbered credential names
- feat(secrets): mask Bearer credentials and JWTs by shape


## [6.1.0] — 2026-10-20

### Added

- feat(secrets): mask configured secret values in logs and notifications

### Fixed

- fix(security): no token chars in Debug; withhold credential headers

### Other

- chore(build): bump .build to 50dd908


## [6.0.0] — 2026-10-19

### Added

- feat(mcp)!: RFC 9728 metadata chosen per request, and its challenges
- feat(tracing)!: otel on OpenTelemetry 0.32, a reqwest client-span layer

### Other

- chore(toolchain): bump Rust 1.98.1 to 1.99.1


## [5.2.0] — 2026-10-18

### Added

- feat(tracing): per-target level ceilings no RUST_LOG can raise

### Other

- chore(phases): notify-actions has its consumer


## [5.1.1] — 2026-10-16

### Fixed

- fix(notify): escape mrkdwn in every value a notify post renders


## [5.1.0] — 2026-10-16

### Added

- feat(notify): NotifyActions attaches buttons to an immediate post


## [5.0.0] — 2026-10-15

### Added

- feat(mcp)!: transport entry points return a typed TransportError

### Fixed

- fix(tracing)!: OTLP init failures reach the log; a guard flushes export
- fix(server): a streamed MCP call completes when its stream ends
- fix(auth): every API-key check reads one trimmed key

### Other

- chore(phases): ledger every opt-in MCP surface no service consumes


## [4.4.1] — 2026-10-14

### Fixed

- fix(package): keep the dangling .claude link out of the crate


## [4.4.0] — 2026-10-14

### Added

- feat(mcp): CallerAuthHook, a verified platform token as the caller
- feat(mcp): the registry refuses identity tools to a context without one

### Other

- docs(agents): move the agent knowledge into the private dravr-savoir


## [4.3.0] — 2026-10-13

### Added

- feat(mcp): ToolContext::client_id, the client the host verified


## [4.2.0] — 2026-10-07

### Added

- feat(notifications): send_with_receipt returns Resend's message id


## [4.1.0] — 2026-10-04

### Added

- feat(tasks): add TaskSignalBus to reach task runs on other instances

### Fixed

- fix(tasks): pin TaskSignalBus::publish's Err contract and failure text


## [4.0.0] — 2026-10-03

### Added

- feat(mcp): Listed<T>, the one shape of a list result
- feat(mcp): TaskOptions::host_swept, for a host with its own sweeper
- feat(mcp): ToolCall::new, so a tools/call is never a struct literal
- feat(testkit): drive a host's own router with McpTestClient::over_router
- feat(mcp): opt-in HTTP sessions, and the client's answers POSTed back
- feat(mcp): POST /mcp streams what a call sends before its response
- feat(mcp): ToolContext::client, a running call's channel to its client
- feat(mcp): logging, elicitation and client-response wire types
- feat(mcp): Content models every ContentBlock of the specification
- feat(mcp): mcp_router serves the RFC 9728 protected-resource metadata
- feat(mcp): tools/list honours params.cursor and pages with nextCursor
- feat(otel): OtelObserver, MCP semantic-convention spans and metrics
- feat(mcp): Observer, a passive hook around every MCP dispatch
- feat(tracing): the W3C trace context crosses every HTTP hop
- feat(server): a slow request completes with a WARN line
- feat(testkit): an MCP test client, a port-0 server and assertions
- feat(mcp): schema-validation checks a call against its tool's schemas
- feat(mcp)!: ToolContext carries the request's _meta, typed
- feat(mcp)!: a Computation declares its output and returns it structured
- feat(mcp): tools/call can answer input_required (SEP-2322)

### Fixed

- fix(mcp): refuse an outputSchema that is not the spec's object schema
- fix(api): keep ServiceError and TransportFailure exhaustive
- fix(mcp): refuse at registration a tool whose output is never an object
- fix(api): mark the public enums that will grow non_exhaustive
- fix(mcp): a sampled message is a Content block under a spec Role
- fix(mcp): a call dropped unanswered fires its cancellation token
- fix(mcp): weigh an Accept type by its most specific range
- fix(mcp): enter an HTTP session in one step after authentication
- fix(mcp): stdio exits at end of input without waiting on held contexts
- fix(mcp): a sessionless caller cancels only calls it can be told to own
- fix(mcp): serve a missing Accept and answer JSON unless SSE is preferred
- fix(mcp): bound the HTTP session store and what a session keeps
- fix(mcp): a cancellation reaches only the requests of its own session
- fix(mcp): serve a request naming 2025-03-26 or 2025-06-18 on its header
- fix(mcp): refuse resource contents holding both text and blob
- fix(testkit): the test client sends the SEP-2243 mirror headers
- fix(mcp): serve drains requests in flight on SIGTERM before returning
- fix(mcp): POST /mcp states its body limit and refuses past it with 413
- fix(mcp): a loopback server refuses a Host it was not named under
- fix(mcp): enforce SEP-2243 Mcp-Method, Mcp-Name and Mcp-Param headers
- fix(mcp): era follows the MCP-Protocol-Version header, not body alone
- fix(mcp): POST /mcp refuses a non-JSON body (415), narrow Accept (406)
- fix(tracing): init_with_notifications exports spans over OTLP too
- fix(mcp): notifications/cancelled stops the in-flight request
- fix(tasks): the manager sweeps expired tasks on its own
- fix(tasks): tasks/update hands the client's answers to the operation
- fix(tasks): cancel signals the operation; terminal states are final
- fix(tasks): the engine mints task ids from the OS CSPRNG

### Other

- docs(readme): a tool's channel to its client, and opt-in HTTP sessions
- test(conformance): serve the progress, logging and elicitation fixtures
- test(conformance): serve the audio, embedded-resource and mixed fixtures
- docs(tasks): register the single-process reach of task input and cancel
- docs(readme): what POST /mcp requires of a client, and its new knobs


## [3.3.1] — 2026-10-02

### Fixed

- fix(auth): a blank API token is no key


## [3.3.0] — 2026-10-01

### Added

- feat(client): ServiceClient, the client half of request_guard


## [3.2.0] — 2026-09-29

### Added

- feat(iam): GoogleKeySet::decoding_key_for, the one kid-to-key lookup


## [3.1.0] — 2026-09-28

### Added

- feat(mcp): POST /mcp forwards the request headers to the auth hook

### Fixed

- fix(iam): jsonwebtoken 10.3, past the claim type-confusion advisory


## [3.0.0] — 2026-09-26

### Fixed

- fix(iam)!: GoogleKeySet refetches for an unknown kid at most every 30s



## [2.1.0] — 2026-09-25



## [2.0.0] — 2026-09-25



## [1.5.0] — 2026-09-25

### Added

- feat(server): a panicking or late handler answers JSON, never a drop

### Fixed

- fix(mcp): spec conformance for transport, schema and tool dispatch

### Other

- refactor: bool::ok_or and strip_circumfix (Rust 1.98)



## [1.4.0] — 2026-09-23

### Added

- feat(mcp): Computation, a tool stated as one typed operation

### Fixed

- fix(consumer-bump): a job GitHub never started is a bill, not a red tree
- fix(consumer-bump): the gate reads CI for the commit it pushed



## [1.3.0] — 2026-09-22



## [1.2.0] — 2026-09-22



## [1.1.1] — 2026-09-21

### Fixed

- fix(mcp): a 2026-07-28 list result carries its required cache fields



## [1.1.0] — 2026-09-09



## [1.0.1] — 2026-09-07

### Fixed

- fix(mcp): an output schema is a document, not the input subset

### Other

- chore(build): .build 87f8c6d -> 660d542
- test(consumer-bump): the lockstep step runs against stubs in CI
- ci(consumer-bump): reach a private git remote from outside the checkout
- ci(consumer-bump): lockstep can move a git-tag dependency
- ci(notify-consumers): an unlistable org files an issue, never a red run
- ci(notify-consumers): a miss files an issue, never a red release



## [1.0.0] — 2026-09-04

### Other

- ci(consumer-bump): lockstep crates and a dry run



## [0.11.0] — 2026-09-03

Finishes the determinism fix 0.10.0 only half made.

### Fixed

- fix(mcp): `PropertySchema::properties` — the NESTED property map — is
  `BTreeMap`, not `HashMap`. 0.10.0 moved `JsonSchema::properties` and `$defs`
  and claimed schema serialization was deterministic; it was not. A schema whose
  outer keys were stable still reshuffled `properties.x.properties` per process,
  so anything hashing or diffing a real (nested) tool schema still saw drift.
  The 0.10.0 entry below overstates what it fixed — this is the rest of it.
- test(mcp): `nested_schema_keys_serialize_in_order` pins the property at every
  level. Asserted against the serialized string, not `serde_json::to_value`: a
  `Value` map is a `BTreeMap` unless `preserve_order` is on, so it sorts keys
  itself and reports success over an unordered source — and whether that feature
  is on depends on which consumer's build unified it in. The first draft of this
  test made exactly that mistake and passed against the unfixed code.

## [0.10.0] — 2026-09-03

Protocol revision `2026-07-28`, second pass: the two conformance gaps the
HTTP transport still had, plus the seam a host needs to enforce OAuth scopes.
Breaking: `AuthError` is now `#[non_exhaustive]` and has a third variant,
`ToolContext` gained a field (use `..Default::default()`), and
`JsonSchema::properties`/`defs` changed map type.

### Added

- feat(mcp): `AuthError::InsufficientScope { www_authenticate, reason }` —
  rendered by the HTTP transport as `403` **carrying** the RFC 6750 §3.1
  challenge, so a client that authenticated but lacks the grant reads
  `scope="…"` off the header and knows what to re-request. A bare `Forbidden`
  tells it only that it lost. Kept as its own variant rather than a field on
  `Forbidden` so hosts that *construct* a `Forbidden` are untouched.
- feat(mcp): `AuthError` is `#[non_exhaustive]`, so the next rejection reason
  is additive for every consumer instead of a release like this one.
- feat(mcp): `ToolContext::scopes: Vec<String>` — the grant on the credential
  the host validated. Empty is the pre-existing behaviour: a host that never
  populates it enforces nothing and keeps working. The vocabulary stays the
  host's; tronc does not name scopes.
- feat(mcp): `ToolCapability::PROFILE` — reading or writing the caller's own
  identity, split out from `READS_DATA`. It is the split an OAuth resource
  server scopes on: history without identity, or identity without history.
  Folded together, a grant for one is a grant for both and no consent screen
  can say which was asked for.
- feat(mcp): `McpServer::accepts_protocol_version` and
  `advertised_protocol_versions`, public because the HTTP transport is the only
  place a stateless server can judge the header.

### Fixed

- fix(mcp): the HTTP transport read `MCP-Protocol-Version` into request
  metadata that nothing read back — wired in appearance only. A revision the
  server does not speak is now refused with `-32022` and a
  `{supported, requested}` body, instead of being served as though it were
  negotiated.
- fix(iam): `token_source_reports_metadata_absence_distinctly` did not carry
  `#[serial]` though its pair sets `GCE_METADATA_HOST`, a process-global. A
  guard one side of a pair holds guards nothing — the two interleaved and both
  failed, intermittently and only under parallel test threads.
- fix(mcp): `JsonSchema::properties` and `$defs` are `BTreeMap`, not `HashMap`.
  A tool schema is hashed, diffed and checked into generated SDK types by
  consumers; `HashMap` made its key order vary run to run, so identical schemas
  serialized differently and read as drift.

## [0.9.0] — 2026-09-02

Re-release of the yanked 0.8.1 under a breaking version. `Tool::execution`
(SEP-2663) is a new `pub` field, which breaks every struct literal that builds
a `Tool` — `embacle-tool-host` does — so it could not ship as a patch. Content
is otherwise 0.8.1's: the `subscriptions/listen` stream and per-tool task
support.

## [0.8.0] — 2026-08-31

Protocol revision `2026-07-28` conformance. Breaking: `Tool`,
`ToolSchema`, `ServerCapabilities`, `JsonSchema`, `PropertySchema` and
`ToolContext` all gained fields, so exhaustive struct literals need updating —
add `..Default::default()` (every one of these now derives `Default`). The two
reserved error-code constants changed value.

### Added

- feat(mcp): implement the `io.modelcontextprotocol/tasks` extension (SEP-2663)
  — durable task handles returned in lieu of a `tools/call` result and polled
  via `tasks/get`, plus `tasks/update` and `tasks/cancel`. New `mcp::tasks`
  module: the flat `CreateTaskResult`, the five-state lifecycle
  (`working`/`input_required`/`completed`/`failed`/`cancelled`), a `TaskStore`
  seam with an in-memory default, and `TaskManager`. Enabled per server with
  `McpServer::with_task_manager`; without one the extension is absent
  end-to-end rather than advertised-but-unserved.
- feat(mcp): `ToolDispatcher::call_tool_outcome` — a defaulted trait method
  returning `CallToolOutcome::{Immediate, Task}`, so an existing dispatcher
  keeps its behaviour untouched.
- feat(mcp): `ToolContext::client_capabilities` plus `supports_tasks` /
  `declares_extension`, carrying the per-request capability declaration the
  extension's opt-in requires.
- feat(mcp): `ServerCapabilities::extensions` — the specified reverse-DNS
  extension map, distinct from the unspecified `experimental`.
- feat(mcp): `outputSchema` on `Tool` and `ToolSchema`.
- feat(mcp): JSON Schema 2020-12 vocabulary on `JsonSchema`/`PropertySchema` —
  `$schema`, `$defs`, `$ref`, `oneOf`/`anyOf`/`allOf`, `enum`, `const`,
  `default`, `format`, `pattern`, numeric and length and item bounds,
  `additionalProperties`. An empty `type` is omitted, which is what a
  `$ref`-only or composition-only subschema needs.

### Fixed

- fix(mcp): the reserved error codes sat inside the implementation-defined
  band, where no client could recognise them. `MISSING_REQUIRED_CLIENT_CAPABILITY`
  moves `-32003` → `-32021` and `UNSUPPORTED_PROTOCOL_VERSION` `-32004` →
  `-32022`; `HEADER_MISMATCH` (`-32020`) is added. The specification reserves
  `-32020`..`-32099` for itself and `-32000`..`-32019` for implementations.
- fix(mcp): `clientInfo` was rejected as a required `_meta` field though the
  specification types it optional, making every conformant client that omits it
  unreachable with `-32602` before any handler ran.

### Changed

- chore: `chrono` is no longer optional — task timestamps need it
  unconditionally. It is dropped from the `notifications` feature list.

## [0.7.1] — 2026-08-18



## [0.7.0] — 2026-08-17

### Added

- feat(iam): service-to-service auth without a shared secret

### Fixed

- fix: repair the SessionStart bootstrap guard for an empty .build



## [0.6.2] — 2026-08-13



## [0.6.1] — 2026-08-13

### Fixed

- fix(slack): a misconfigured channel pages instead of going quiet post_message/update_message are fire-and-forget, so a renamed channel dropped every notification at WARN with the caller believing it had notified (the dev- rename left notify-routing.yaml on #dravr-{events,pulse,signal,trace} and chat.postMessage answered channel_not_found until a human noticed the silence); operator-actionable codes (channel_not_found, is_archived, not_in_channel, auth/scope family) now log at ERROR with the failing channel so ErrorNotificationLayer routes them out the independent error channel, transient codes stay WARN, and the error layer's own digest failure stays WARN on post_message_await as the recursion break.
- fix(security): constant-time Slack HMAC compare + char-safe token Debug redaction Slack sig uses subtle::ct_eq (was ==, timing leak) and JsonRpcRequest Debug slices the auth token by chars not bytes (was panic on multibyte); both covered by new regression tests.

### Other

- chore(register): ledger + weekly phase review
- chore(register): point at dravr-carnet, the dravr-family register



## [0.6.0] — 2026-07-02

### Added

- feat(notifications): host identity in error digests (NotificationConfig.host) Alerts from processes sharing a service_name/environment (dev laptop vs deployed Cloud Run dev) were indistinguishable — an anonymous 'Environment: development' Slack digest cost a morning of sender archaeology. NotificationConfig gains host (DRAVR_NOTIFY_HOST -> K_REVISION -> HOSTNAME -> HOST env chain, None when unset; hosts that resolve better values set it explicitly), the Slack digest context line renders 'Host:' when present via the new pure context_line helper, and the email digest subject body carries the same identity. Tests cover the env chain and both context-line renderings.



## [0.5.3] — 2026-06-18

### Added

- feat(notify): NotifyEnricher seam (NotifyLayerBuilder::with_enricher) that mutates an event's merged fields once, before both the Slack and PostHog sinks — the host injects derived fields (e.g. a cache-resolved user_email, a display emoji) without each call site repeating them.

### Changed

- Immediate Slack posts render identity-led Block Kit: user_email leads, event signal follows, and *_id identifiers move to a muted context block (kept in full for correlation). `emoji` is lifted into the headline. Batched digests keep the compact single-line format. Additive and backward-compatible (enricher defaults to None).



## [0.3.1] — 2026-05-13

### Other

- style(notify): rustfmt formatter cleanup Formatting-only follow-up to the 8b06475 commit; behaviour unchanged.



## [0.3.0] — 2026-05-12



## [0.2.4] — 2026-05-01

### Added

- feat: add otel feature wiring tracing-opentelemetry OTLP exporter Opt-in feature; OTLP/gRPC layer activates when OTEL_EXPORTER_OTLP_ENDPOINT is set, no-op otherwise; service name from OTEL_SERVICE_NAME (default 'dravr-service').

### Fixed

- fix(notifications): use Duration::from_mins(1) for clippy::duration_suboptimal_units (Rust 1.95 pedantic lint)



## [0.2.3] — 2026-04-10

### Other

- build: prune tokio features and remove unused transitive deps



## [0.2.2] — 2026-03-31

### Fixed

- fix: resolve error handling violations found by dravr-build-config validation



## [0.2.1] — 2026-03-26



## [0.2.0] — 2026-03-26

### Added

- feat: add notifications module with Slack, email, and error tracing layer


