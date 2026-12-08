// ABOUTME: Root library for dravr-tronc shared MCP server infrastructure
// ABOUTME: Re-exports protocol types, server, transports, auth, health, CLI, and tracing modules
//
// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 dravr.ai

//! # dravr-tronc
//!
//! Shared MCP server infrastructure for dravr-xxx microservices.
//! Provides JSON-RPC 2.0 protocol types, a generic `McpServer<S>`,
//! stdio/HTTP transports, bearer auth middleware, health check traits,
//! CLI argument parsing, and tracing initialization.
//!
//! Opt-in leaf helpers ride along behind their own features: `geo` (the
//! great-circle distance and the encoded-polyline codec), `text` (accent
//! folding for matching typed names) and `apns` (Apple's `.p8` key and the
//! APNs provider client).
//!
//! ## Quick Start
//!
//! ```rust,ignore
//! use dravr_tronc::mcp::{McpServer, ToolRegistry};
//! use dravr_tronc::server::cli::ServerArgs;
//!
//! let registry = ToolRegistry::<MyState>::new();
//! let state = Arc::new(RwLock::new(MyState::default()));
//! let server = Arc::new(McpServer::new("my-server", "0.1.0", registry, state));
//! ```

#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::str_to_string
    )
)]

#[cfg(feature = "apns")]
pub mod apple;
pub mod dates;
#[cfg(feature = "dpop")]
pub mod dpop;
pub mod error;
#[cfg(feature = "geo")]
pub mod geo;
#[cfg(feature = "http-client")]
pub mod http_client;
#[cfg(feature = "google-iam")]
pub mod iam;
pub mod mcp;
#[cfg(any(feature = "notifications", feature = "apns"))]
pub mod notifications;
#[cfg(feature = "notifications")]
pub mod notify;
pub mod notify_target;
pub mod secrets;
pub mod server;
#[cfg(feature = "service-client")]
pub mod service_client;
#[cfg(feature = "testkit")]
pub mod testkit;
#[cfg(feature = "text")]
pub mod text;

// Convenience re-exports
pub use mcp::auth::{AuthError, AuthHook};
#[cfg(feature = "computation")]
pub use mcp::computation::Computation;
pub use mcp::server::{InstructionsSource, McpServer};
pub use mcp::tool::{McpTool, RequestMeta, ToolCapabilities, ToolContext, ToolRegistry};
pub use mcp::{auth, modern, protocol, schema, transport};
pub use notify_target::NOTIFY_TARGET;
