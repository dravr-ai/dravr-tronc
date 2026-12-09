// ABOUTME: Resend API client — one key, one retry policy, every call: email, contacts, broadcasts
// ABOUTME: Shared by the alert mailer (EmailClient) and a host's transactional and broadcast mail
//
// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 dravr.ai

//! The Resend client every dravr service sends email through.
//!
//! Resend's rate limit is per team, across every API key, and a service's
//! alert mail, its transactional mail and its broadcasts share one
//! `RESEND_API_KEY`. Two clients on that key, one of which gives up on a
//! `429`, meant an error alert fired during a burst of password-reset mail was
//! dropped rather than delayed. One client, one retry policy: a `429` is
//! retried after the reset Resend advertises, within a bound, whichever
//! endpoint answered it.
//!
//! - `email`: transactional sends (`ResendEmail`, and `ResendMessage` for
//!   custom headers such as `List-Unsubscribe`)
//! - `contacts`: the team's global contacts and their segments
//! - `broadcasts`: a broadcast to a segment, created and sent
//! - `webhook`: the Svix signature on Resend's webhooks, and the `contact.*`
//!   event payload
//!
//! Every request carries the API key as a bearer token, a `User-Agent` (Resend
//! answers `403` to a request without one) and `Content-Type:
//! application/json`. The key is never logged, and no error text carries a
//! request URL.

mod broadcasts;
mod contacts;
mod email;
mod webhook;

use std::error::Error;
use std::fmt;
use std::future::Future;
use std::time::Duration;

use percent_encoding::{utf8_percent_encode, AsciiSet, PercentEncode, CONTROLS};
use reqwest::header::{HeaderMap, CONTENT_TYPE, USER_AGENT};
use reqwest::{Client, Method, RequestBuilder, Response, StatusCode};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::time::sleep;
use tracing::warn;

use crate::http_client::describe_request_error;

pub use broadcasts::ResendBroadcast;
pub use contacts::{
    ResendContact, ResendContactDeleted, ResendContactUpdate, ResendListedContact, ResendTopic,
    ResendTopicSubscription,
};
pub use email::{ResendBody, ResendEmail, ResendMessage, ResendReceipt};
pub use webhook::{
    verify_resend_webhook, ResendContactEventData, ResendContactTopicsEventData,
    ResendWebhookError, ResendWebhookEvent, ResendWebhookHeaders, CONTACT_TOPICS_UPDATED_EVENT,
    CONTACT_UPDATED_EVENT,
};

/// Origin of Resend's API: where every call goes unless a caller names another
/// with [`ResendClient::with_api_origin`].
const RESEND_API_ORIGIN: &str = "https://api.resend.com";

/// The `User-Agent` every request carries. Resend refuses a request without
/// one (`403`, error code `1010`), and a host's HTTP client may set none.
const RESEND_USER_AGENT: &str = concat!("dravr-tronc/", env!("CARGO_PKG_VERSION"));

/// The `Content-Type` every request carries.
const JSON_CONTENT_TYPE: &str = "application/json";

/// Maximum number of automatic retries after a `429 Too Many Requests`.
const MAX_RETRIES: u32 = 3;

/// Upper bound on how long a call waits for a rate-limit reset.
///
/// Resend's per-second limit resets within a second; a reset window longer
/// than this is a daily or monthly cap, where holding the caller (an inline
/// password-reset handler, the alert dispatcher) is worse than failing the call.
const MAX_RETRY_DELAY: Duration = Duration::from_secs(5);

/// Backoff used when a `429` arrives without a usable reset header.
const DEFAULT_RETRY_DELAY: Duration = Duration::from_secs(1);

/// Floor applied to every retry so a `0`-second reset cannot become a tight loop.
const RETRY_DELAY_FLOOR: Duration = Duration::from_millis(200);

/// Bytes a path segment cannot carry literally: the URL delimiters, the
/// percent sign itself, space, and the characters a URL never carries
/// unescaped. An email address keeps its `@` and `+`, as in Resend's examples.
const PATH_SEGMENT: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'/')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'[')
    .add(b'\\')
    .add(b']')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');

/// Why a Resend call failed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ResendError {
    /// The client was given an empty API key, which Resend can only refuse.
    MissingApiKey,
    /// The request never went out, or its response never arrived. The text is
    /// built by [`describe_request_error`], so it carries no URL.
    Transport(String),
    /// Resend answered with a non-success status — for a `429`, once the retry
    /// budget or the wait bound was exhausted.
    Api {
        /// The HTTP status Resend answered with.
        status: u16,
        /// Resend's response body, which names the reason.
        body: String,
    },
    /// Resend answered with a success status and a body that is not the shape
    /// its documentation gives for that call. The text is built by
    /// [`describe_request_error`], so it carries no URL.
    Decode(String),
}

impl fmt::Display for ResendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingApiKey => f.write_str("Resend API key is empty"),
            Self::Transport(reason) => write!(f, "Resend request failed: {reason}"),
            Self::Api { status, body } => write!(f, "Resend API error (HTTP {status}): {body}"),
            Self::Decode(reason) => write!(f, "Resend answer did not parse: {reason}"),
        }
    }
}

impl Error for ResendError {}

/// The `{object, id}` Resend answers a create or an update with.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[non_exhaustive]
pub struct ResendObject {
    /// The kind of object, e.g. `"contact"` or `"broadcast"`.
    pub object: String,
    /// The object's id.
    pub id: String,
}

/// The `{id}` Resend answers some calls with: a broadcast sent, a contact
/// added to a segment.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[non_exhaustive]
pub struct ResendId {
    /// The id Resend answered with.
    pub id: String,
}

/// A Resend API client.
///
/// Cheap to clone: the HTTP client is a pooled handle. It has no `Debug`, so
/// the key it holds cannot reach a log through a `{:?}`.
#[derive(Clone)]
pub struct ResendClient {
    http: Client,
    api_key: String,
    api_origin: String,
}

impl ResendClient {
    /// A client calling Resend at `https://api.resend.com` with `api_key`
    /// over `http`.
    ///
    /// Takes the HTTP client so a host can pass the one it already configured
    /// (timeouts, pooling) rather than growing a second pool.
    ///
    /// # Errors
    ///
    /// [`ResendError::MissingApiKey`] when `api_key` is empty.
    pub fn new(http: Client, api_key: impl Into<String>) -> Result<Self, ResendError> {
        Self::with_api_origin(http, api_key, RESEND_API_ORIGIN)
    }

    /// A client calling the Resend API at `api_origin` instead of
    /// `https://api.resend.com`.
    ///
    /// `api_origin` is a scheme and authority, e.g. `http://127.0.0.1:4010`; a
    /// trailing slash is dropped. Every call keeps its path (`/emails`,
    /// `/contacts`, `/broadcasts`, …), so a stand-in serving those paths
    /// receives exactly what Resend would: the API key included, as the bearer
    /// of every call. An origin other than Resend's is one trusted with that
    /// key.
    ///
    /// # Errors
    ///
    /// [`ResendError::MissingApiKey`] when `api_key` is empty.
    pub fn with_api_origin(
        http: Client,
        api_key: impl Into<String>,
        api_origin: impl Into<String>,
    ) -> Result<Self, ResendError> {
        let api_key = api_key.into();
        if api_key.is_empty() {
            return Err(ResendError::MissingApiKey);
        }
        let mut api_origin = api_origin.into();
        while api_origin.ends_with('/') {
            api_origin.pop();
        }
        Ok(Self {
            http,
            api_key,
            api_origin,
        })
    }

    /// A request to `path` on this client's origin, carrying the bearer, the
    /// `User-Agent` and the JSON content type.
    fn request(&self, method: Method, path: &str) -> RequestBuilder {
        self.http
            .request(method, format!("{}{path}", self.api_origin))
            .bearer_auth(&self.api_key)
            .header(USER_AGENT, RESEND_USER_AGENT)
            .header(CONTENT_TYPE, JSON_CONTENT_TYPE)
    }

    /// Send `method path` with `body` as its JSON (no body when `None`), under
    /// the `429` retry plan, and return the success answer.
    async fn execute<B>(
        &self,
        method: &Method,
        path: &str,
        body: Option<&B>,
    ) -> Result<Response, ResendError>
    where
        B: Serialize + Sync + ?Sized,
    {
        call_with_retry(|| {
            let mut request = self.request(method.clone(), path);
            if let Some(body) = body {
                request = request.json(body);
            }
            request.send()
        })
        .await
    }

    /// [`execute`](Self::execute), reading the success answer as `T`.
    async fn call<B, T>(
        &self,
        method: &Method,
        path: &str,
        body: Option<&B>,
    ) -> Result<T, ResendError>
    where
        B: Serialize + Sync + ?Sized,
        T: DeserializeOwned,
    {
        self.execute(method, path, body)
            .await?
            .json::<T>()
            .await
            .map_err(|e| ResendError::Decode(describe_request_error(e)))
    }
}

/// `value` escaped for use as one path segment: an id or an email address in
/// `/contacts/{id_or_email}`.
fn path_segment(value: &str) -> PercentEncode<'_> {
    utf8_percent_encode(value, PATH_SEGMENT)
}

/// Send through `send` until it succeeds, a non-`429` failure arrives, or the
/// `429` retry plan gives up.
async fn call_with_retry<F, Fut>(mut send: F) -> Result<Response, ResendError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<Response, reqwest::Error>>,
{
    let mut attempt: u32 = 0;
    loop {
        let response = send()
            .await
            .map_err(|e| ResendError::Transport(describe_request_error(e)))?;
        let status = response.status();
        if status.is_success() {
            return Ok(response);
        }

        let retry = if status == StatusCode::TOO_MANY_REQUESTS {
            plan_retry(attempt, retry_delay_from_headers(response.headers()))
        } else {
            None
        };
        let Some(delay) = retry else {
            let body = response
                .text()
                .await
                .unwrap_or_else(|_| "no body".to_owned());
            return Err(ResendError::Api {
                status: status.as_u16(),
                body,
            });
        };

        attempt += 1;
        warn!(
            attempt,
            delay_ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
            "Resend rate limit (HTTP 429) — waiting for the reset, then retrying"
        );
        sleep(delay).await;
    }
}

/// Resend's reset hint as a backoff: the standard `Retry-After` (delta
/// seconds), else Resend's `RateLimit-Reset` (seconds until the window
/// resets). `None` when neither is a non-negative integer.
fn parse_retry_delay(retry_after: Option<&str>, ratelimit_reset: Option<&str>) -> Option<Duration> {
    let secs = |v: Option<&str>| v.and_then(|s| s.trim().parse::<u64>().ok());
    secs(retry_after)
        .or_else(|| secs(ratelimit_reset))
        .map(Duration::from_secs)
}

/// Whether to retry a `429`, and how long to wait first: `None` once `attempt`
/// reaches [`MAX_RETRIES`] or the reset exceeds [`MAX_RETRY_DELAY`].
fn plan_retry(attempt: u32, hint: Option<Duration>) -> Option<Duration> {
    if attempt >= MAX_RETRIES {
        return None;
    }
    let delay = hint.unwrap_or(DEFAULT_RETRY_DELAY);
    (delay <= MAX_RETRY_DELAY).then(|| delay.max(RETRY_DELAY_FLOOR))
}

/// The retry backoff a Resend response's rate-limit headers advertise.
fn retry_delay_from_headers(headers: &HeaderMap) -> Option<Duration> {
    let get = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    parse_retry_delay(get("retry-after"), get("ratelimit-reset"))
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::future::{ready, Ready};
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;

    fn answer(status: u16, headers: &[(&str, &str)], body: &'static str) -> Response {
        let mut builder = http::Response::builder().status(status);
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        Response::from(builder.body(body).expect("response")) // Safe: test assertion
    }

    /// Replays `answers` in order, returning the success body or the error,
    /// and counts the sends made.
    async fn replay(answers: Vec<Response>) -> (Result<String, ResendError>, u32) {
        let mut answers = VecDeque::from(answers);
        let sends = AtomicU32::new(0);
        let result = call_with_retry(|| -> Ready<Result<Response, reqwest::Error>> {
            sends.fetch_add(1, Ordering::SeqCst);
            ready(Ok(answers
                .pop_front()
                .expect("a send past the scripted answers"))) // Safe: test assertion
        })
        .await;
        let result = match result {
            Ok(response) => Ok(response.text().await.expect("body")), // Safe: test assertion
            Err(error) => Err(error),
        };
        (result, sends.load(Ordering::SeqCst))
    }

    #[tokio::test]
    async fn a_429_is_retried_after_its_reset_and_then_succeeds() {
        let (result, sends) = replay(vec![
            answer(429, &[("retry-after", "0")], "slow down"),
            answer(200, &[], r#"{"id":"e-1"}"#),
        ])
        .await;
        assert_eq!(result, Ok(r#"{"id":"e-1"}"#.to_owned()));
        assert_eq!(sends, 2);
    }

    #[tokio::test]
    async fn a_persistent_429_gives_up_after_three_retries() {
        let (result, sends) = replay(
            (0..4)
                .map(|_| answer(429, &[("ratelimit-reset", "0")], "still limited"))
                .collect(),
        )
        .await;
        assert_eq!(
            result,
            Err(ResendError::Api {
                status: 429,
                body: "still limited".to_owned()
            })
        );
        assert_eq!(sends, 4, "one send plus MAX_RETRIES retries");
    }

    #[tokio::test]
    async fn a_daily_cap_is_not_waited_out() {
        let (result, sends) = replay(vec![answer(
            429,
            &[("ratelimit-reset", "3600")],
            "daily quota",
        )])
        .await;
        assert!(matches!(result, Err(ResendError::Api { status: 429, .. })));
        assert_eq!(sends, 1);
    }

    #[tokio::test]
    async fn any_other_failure_is_not_retried_and_keeps_resends_reason() {
        let (result, sends) = replay(vec![answer(
            422,
            &[("retry-after", "0")],
            r#"{"name":"validation_error"}"#,
        )])
        .await;
        assert_eq!(
            result,
            Err(ResendError::Api {
                status: 422,
                body: r#"{"name":"validation_error"}"#.to_owned()
            })
        );
        assert_eq!(sends, 1);
    }

    #[test]
    fn retry_after_wins_over_ratelimit_reset() {
        assert_eq!(
            parse_retry_delay(Some("2"), Some("9")),
            Some(Duration::from_secs(2))
        );
        assert_eq!(
            parse_retry_delay(Some("soon"), Some("3")),
            Some(Duration::from_secs(3))
        );
        assert_eq!(parse_retry_delay(Some(""), Some(" ")), None);
    }

    #[test]
    fn the_retry_plan_floors_defaults_and_bounds_the_wait() {
        assert_eq!(plan_retry(0, Some(Duration::ZERO)), Some(RETRY_DELAY_FLOOR));
        assert_eq!(plan_retry(0, None), Some(DEFAULT_RETRY_DELAY));
        assert_eq!(
            plan_retry(2, Some(Duration::from_secs(5))),
            Some(Duration::from_secs(5))
        );
        assert_eq!(plan_retry(0, Some(Duration::from_secs(6))), None);
        assert_eq!(plan_retry(MAX_RETRIES, Some(Duration::ZERO)), None);
    }

    #[test]
    fn an_empty_key_is_refused_at_construction() {
        assert!(matches!(
            ResendClient::new(Client::new(), ""),
            Err(ResendError::MissingApiKey)
        ));
        assert!(matches!(
            ResendClient::with_api_origin(Client::new(), "", "http://127.0.0.1:1"),
            Err(ResendError::MissingApiKey)
        ));
        assert!(ResendClient::new(Client::new(), "re_key").is_ok());
    }

    #[test]
    fn the_default_origin_is_resend_and_a_named_one_drops_its_trailing_slash() {
        // Written out, not derived from the constant: this is the origin every
        // consumer of `ResendClient::new` calls.
        let client = ResendClient::new(Client::new(), "re_key").expect("client"); // Safe: test assertion
        assert_eq!(client.api_origin, "https://api.resend.com");

        let client =
            ResendClient::with_api_origin(Client::new(), "re_key", "http://127.0.0.1:4010//")
                .expect("client"); // Safe: test assertion
        assert_eq!(client.api_origin, "http://127.0.0.1:4010");
    }

    #[test]
    fn the_user_agent_names_the_crate_and_its_version() {
        assert_eq!(
            RESEND_USER_AGENT,
            format!("dravr-tronc/{}", env!("CARGO_PKG_VERSION"))
        );
    }

    #[test]
    fn a_path_segment_keeps_an_email_and_escapes_url_delimiters() {
        assert_eq!(
            path_segment("steve.wozniak+news@gmail.com").to_string(),
            "steve.wozniak+news@gmail.com"
        );
        assert_eq!(
            path_segment("a/b?c#d e%f").to_string(),
            "a%2Fb%3Fc%23d%20e%25f"
        );
        assert_eq!(path_segment("éa").to_string(), "%C3%A9a");
    }

    #[test]
    fn the_api_error_keeps_status_and_body_and_a_decode_error_says_so() {
        assert_eq!(
            ResendError::Api {
                status: 422,
                body: "bad".to_owned()
            }
            .to_string(),
            "Resend API error (HTTP 422): bad"
        );
        assert_eq!(
            ResendError::Decode("missing field `id`".to_owned()).to_string(),
            "Resend answer did not parse: missing field `id`"
        );
    }
}
