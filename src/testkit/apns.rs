// ABOUTME: FakeApns — a loopback stand-in for Apple's push service that speaks HTTP/2 only
// ABOUTME: Records every push it receives and answers from a script, 200 when the script is empty
//
// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 dravr.ai

use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::sync::{Arc, Mutex, PoisonError};

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode, Uri, Version};
use axum::response::Response;
use axum::{Json, Router};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tracing::error;

use crate::dates::Timestamp;

/// One answer [`FakeApns`] gives, in the order queued.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FakeApnsAnswer {
    status: u16,
    reason: Option<String>,
    timestamp_ms: Option<i64>,
}

impl FakeApnsAnswer {
    /// `200`, echoing the request's `apns-id` or assigning one.
    #[must_use]
    pub const fn accepted() -> Self {
        Self {
            status: 200,
            reason: None,
            timestamp_ms: None,
        }
    }

    /// `status` with `{"reason": reason}`, as APNs answers an error.
    #[must_use]
    pub fn rejected(status: u16, reason: impl Into<String>) -> Self {
        Self {
            status,
            reason: Some(reason.into()),
            timestamp_ms: None,
        }
    }

    /// `410 Unregistered` with the `timestamp` (milliseconds) at which APNs
    /// last knew the token to be invalid.
    #[must_use]
    pub fn unregistered(at: Timestamp) -> Self {
        Self {
            status: 410,
            reason: Some("Unregistered".to_owned()),
            timestamp_ms: Some(at.epoch_millis()),
        }
    }
}

/// One push [`FakeApns`] received over HTTP/2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FakeApnsRequest {
    /// The request method.
    pub method: String,
    /// The request path, `/3/device/<token>` for a well-formed push.
    pub path: String,
    /// Every header, names lowercase; a repeated header keeps its last value.
    pub headers: BTreeMap<String, String>,
    /// The body, parsed as JSON (`Null` when it is not JSON).
    pub body: Value,
}

impl FakeApnsRequest {
    /// The device token the path names.
    #[must_use]
    pub fn device_token(&self) -> Option<&str> {
        self.path.strip_prefix("/3/device/")
    }

    /// The value of header `name` (lowercase).
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(String::as_str)
    }

    /// The provider token the `authorization: bearer <token>` header carries.
    #[must_use]
    pub fn bearer(&self) -> Option<&str> {
        self.header("authorization")?.strip_prefix("bearer ")
    }
}

#[derive(Default)]
struct Shared {
    script: Mutex<VecDeque<FakeApnsAnswer>>,
    seen: Mutex<Vec<FakeApnsRequest>>,
}

/// A stand-in for APNs on `127.0.0.1:0`, for a test of a push sender.
///
/// It speaks HTTP/2 only, as APNs does: an HTTP/1.1 request is answered
/// `505 HTTP Version Not Supported` and not recorded, so a sender that would
/// fall back to HTTP/1.1 fails here instead of in production. Point
/// `ApnsClient::with_endpoints` at [`Self::origin`] for both environments.
///
/// ```rust,ignore
/// let fake = FakeApns::start().await?;
/// fake.answer(FakeApnsAnswer::rejected(400, "BadDeviceToken"));
/// let client = ApnsClient::with_endpoints(key, "ai.dravr.app", fake.origin(), fake.origin())?;
/// let outcome = client.send(token, ApnsEnvironment::Sandbox, &notification).await;
/// assert_eq!(fake.requests()[0].device_token(), Some(token));
/// ```
#[derive(Clone)]
pub struct FakeApns {
    origin: String,
    /// Arc: the server task's handler records into it and answers from it
    /// while the test, through any clone of this handle, scripts and reads.
    shared: Arc<Shared>,
}

impl FakeApns {
    /// A stand-in serving until the runtime shuts down.
    ///
    /// # Errors
    ///
    /// When the loopback listener cannot be bound.
    pub async fn start() -> io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let origin = format!("http://{addr}");
        let shared = Arc::new(Shared::default());
        let app = Router::new()
            .fallback(receive)
            .with_state(Arc::clone(&shared));
        tokio::spawn(async move {
            if let Err(e) = axum::serve(listener, app).await {
                error!(error = %e, %addr, "FakeApns stopped");
            }
        });
        Ok(Self { origin, shared })
    }

    /// `http://127.0.0.1:<port>`, for both of a client's environments.
    #[must_use]
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// Queue `answer` for the next push; once the queue is empty every push
    /// is answered [`FakeApnsAnswer::accepted`].
    pub fn answer(&self, answer: FakeApnsAnswer) {
        self.shared
            .script
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push_back(answer);
    }

    /// Every HTTP/2 push received so far, in order.
    #[must_use]
    pub fn requests(&self) -> Vec<FakeApnsRequest> {
        self.shared
            .seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

async fn receive(
    State(shared): State<Arc<Shared>>,
    method: Method,
    version: Version,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    use axum::response::IntoResponse;

    if version != Version::HTTP_2 {
        return StatusCode::HTTP_VERSION_NOT_SUPPORTED.into_response();
    }
    let request = FakeApnsRequest {
        method: method.to_string(),
        path: uri.path().to_owned(),
        headers: headers
            .iter()
            .map(|(name, value)| {
                (
                    name.as_str().to_owned(),
                    String::from_utf8_lossy(value.as_bytes()).into_owned(),
                )
            })
            .collect(),
        body: serde_json::from_slice(&body).unwrap_or(Value::Null),
    };
    let apns_id = request
        .header("apns-id")
        .map_or_else(assigned_id, str::to_owned);
    shared
        .seen
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(request);
    let answer = shared
        .script
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .pop_front()
        .unwrap_or_else(FakeApnsAnswer::accepted);

    let status = StatusCode::from_u16(answer.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let id_header = [("apns-id", apns_id)];
    if status == StatusCode::OK {
        return (status, id_header).into_response();
    }
    let mut body = json!({ "reason": answer.reason.unwrap_or_default() });
    if let Some(timestamp) = answer.timestamp_ms {
        body["timestamp"] = Value::from(timestamp);
    }
    (status, id_header, Json(body)).into_response()
}

/// A random canonical UUID, as APNs assigns when a push names none.
fn assigned_id() -> String {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).unwrap_or_default();
    let hex = format!("{:032x}", u128::from_be_bytes(bytes));
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}
