// ABOUTME: APNs provider client — one alert to one device token over HTTP/2, under a cached ES256 token
// ABOUTME: Retries 429 TooManyRequests, 500, 503 and lost connections; answers a typed ApnsOutcome
//
// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 dravr.ai

//! The Apple Push Notification service provider API, token-based.
//!
//! [`ApnsClient::send`] posts one [`ApnsNotification`] to
//! `/3/device/<token>` on the host of the token's [`ApnsEnvironment`] and
//! reads Apple's answer into an [`ApnsOutcome`] the caller acts on: a dead
//! token is retired, a misconfigured provider leaves every device alone.
//!
//! What Apple documents, and what this client does about it:
//!
//! - **HTTP/2 only**, TLS 1.2 or later. The client speaks HTTP/2 from the
//!   first byte and keeps its connections pooled: Apple asks a provider to
//!   reuse a connection for hours rather than open one per push.
//! - **Provider token.** An ES256 JWT `{alg, kid}` / `{iss: team, iat}`
//!   signed with the team's `.p8` key ([`AppleP8Key`]). APNs rejects one more
//!   than an hour old and refuses a new one more than once every 20 minutes
//!   per connection, so the token is cached and re-signed after 50 minutes.
//!   `403 ExpiredProviderToken` re-signs it once, and only when it is at least
//!   20 minutes old — a younger one was refused because this host's clock is
//!   wrong, which is answered [`ApnsOutcome::ProviderMisconfigured`].
//! - **Keys are per environment.** A team-scoped key Apple issues today is
//!   restricted to Sandbox or Production (older keys may serve both); a key
//!   used against the other environment is answered
//!   `403 BadEnvironmentKeyIdInToken`, which reads here as
//!   [`ApnsOutcome::ProviderMisconfigured`].
//! - **Headers.** `apns-push-type: alert` (every payload here is an alert),
//!   `apns-topic` the app's bundle id, `apns-priority`, and `apns-id`,
//!   `apns-collapse-id` and `apns-expiration` when the notification carries
//!   them.
//! - **Retries.** Apple's do-not-retry list (`BadDeviceToken`,
//!   `DeviceTokenNotForTopic`, `Forbidden`, `ExpiredToken`, `Unregistered`,
//!   `PayloadTooLarge`) is never retried. `429 TooManyRequests` (too many
//!   pushes to one device), `500`, `503` and a request that got no answer are
//!   retried up to three times after the first send, waiting 0.5 s, 2 s and
//!   5 s (each ±20%), with 10 s allowed per send; then the send is
//!   [`ApnsOutcome::GaveUp`]. Apple says a `5xx` may be retried "after 15
//!   minutes"; the seconds-scale retry here rides out a server shutting down
//!   (`503 Shutdown`, after which a new connection reaches another server),
//!   and a send that still fails is the caller's to retry later.
//!   `429 TooManyProviderTokenUpdates` is not retried: it says the token
//!   changed too often, which another send cannot fix.
//!
//! The device token is part of the request URL, so no error text carries a
//! URL ([`describe_request_error`]) and the token is never logged. The client
//! reads no environment variable: the host loads the key and names the topic.

mod payload;
mod token;

use std::error::Error;
use std::fmt;
use std::time::{Duration, Instant};

use reqwest::header::{HeaderValue, AUTHORIZATION};
use reqwest::{Client, Response, StatusCode};
use serde::{Deserialize, Serialize};
use tokio::time;
use tracing::{error, warn};

use crate::apple::{AppleKeyError, AppleP8Key};
use crate::dates::Timestamp;
use crate::http_client::describe_request_error;
use token::{ProviderTokens, Renewal};

pub use payload::{
    ApnsNotification, ApnsPayload, ApnsPayloadError, ApnsPriority, MAX_COLLAPSE_ID_BYTES,
    MAX_PAYLOAD_BYTES,
};

/// Apple's production APNs host.
pub const PRODUCTION_ORIGIN: &str = "https://api.push.apple.com";

/// Apple's development (sandbox) APNs host.
pub const SANDBOX_ORIGIN: &str = "https://api.sandbox.push.apple.com";

/// Time allowed for one send, from connect to the end of Apple's answer.
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(10);

/// The waits before each retry: three retries after the first send.
const RETRY_DELAYS: [Duration; 3] = [
    Duration::from_millis(500),
    Duration::from_secs(2),
    Duration::from_secs(5),
];

/// The environment a device token was issued in, which picks the APNs host.
///
/// A token from a development-signed build is valid only on the sandbox host,
/// one from a distribution build only on production. Sent to the wrong host,
/// a token is answered `400 BadDeviceToken` and never tried on the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ApnsEnvironment {
    /// `api.sandbox.push.apple.com`: development builds.
    Sandbox,
    /// `api.push.apple.com`: `TestFlight` and App Store builds.
    Production,
}

impl ApnsEnvironment {
    /// `"sandbox"` or `"production"`, as stored and as the serde form spells it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sandbox => "sandbox",
            Self::Production => "production",
        }
    }

    /// The environment `value` names, exactly as [`Self::as_str`] spells it.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "sandbox" => Some(Self::Sandbox),
            "production" => Some(Self::Production),
            _ => None,
        }
    }
}

impl fmt::Display for ApnsEnvironment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What became of one send.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ApnsOutcome {
    /// APNs accepted the notification for delivery (`200`). Accepted is not
    /// delivered: APNs is best-effort and may store, coalesce or drop it.
    Accepted {
        /// The `apns-id` APNs answered with: the one sent, or one it assigned.
        apns_id: Option<String>,
    },
    /// The device token will never be delivered to again: `410 Unregistered`
    /// or `410 ExpiredToken`, `400 BadDeviceToken` (or a token that is not
    /// hex), `400 DeviceTokenNotForTopic`. Retire it.
    DeadToken {
        /// Apple's reason.
        reason: String,
        /// For a `410`, when APNs last knew the token to be invalid. A token
        /// registered after that instant is a fresh registration of the same
        /// token, which must not be retired.
        unregistered_at: Option<Timestamp>,
    },
    /// The provider side is wrong — the key, the team, the topic or the
    /// clock — so every send through this client will fail the same way.
    /// Leave the device alone and fix the configuration.
    ProviderMisconfigured {
        /// The HTTP status, when APNs answered.
        status: Option<u16>,
        /// Apple's reason, or what failed before a request went out.
        reason: String,
    },
    /// APNs refused this notification for a reason that is neither the
    /// device's nor the provider's (`413 PayloadTooLarge`, `400
    /// BadExpirationDate`, `429 TooManyProviderTokenUpdates`, …). Not retried.
    Rejected {
        /// The HTTP status.
        status: u16,
        /// Apple's reason.
        reason: String,
    },
    /// Every send failed transiently (`429 TooManyRequests`, `500`, `503`, no
    /// answer) and the retries ran out. The caller may try again later.
    GaveUp {
        /// Sends made.
        attempts: u32,
        /// What the last one met, with no URL in it.
        last: String,
    },
}

/// Why an [`ApnsClient`] could not be built.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ApnsError {
    /// The topic (the app's bundle id) is blank.
    MissingTopic,
    /// The HTTP client could not be built. The text carries no URL.
    Client(String),
}

impl fmt::Display for ApnsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingTopic => f.write_str("APNs topic (the app's bundle id) is empty"),
            Self::Client(reason) => write!(f, "APNs HTTP/2 client could not be built: {reason}"),
        }
    }
}

impl Error for ApnsError {}

/// An APNs provider for one app (one topic), signing with one key.
///
/// Cheap to share behind an `Arc`; every send through it uses its pooled
/// HTTP/2 connections and its one cached provider token. It has no `Debug`,
/// so neither a token nor a device token can reach a log through a `{:?}`.
pub struct ApnsClient {
    http: Client,
    tokens: ProviderTokens,
    topic: String,
    sandbox_origin: String,
    production_origin: String,
    retry_delays: Vec<Duration>,
}

impl ApnsClient {
    /// A client pushing to the app whose bundle id is `topic`, signing its
    /// provider tokens with `key`, on Apple's own hosts.
    ///
    /// # Errors
    ///
    /// [`ApnsError::MissingTopic`] for a blank topic, [`ApnsError::Client`]
    /// when the HTTP/2 client cannot be built.
    pub fn try_new(key: AppleP8Key, topic: impl Into<String>) -> Result<Self, ApnsError> {
        Self::with_endpoints(key, topic, SANDBOX_ORIGIN, PRODUCTION_ORIGIN)
    }

    /// A client sending to `sandbox_origin` and `production_origin` instead
    /// of Apple's hosts: a stand-in such as `testkit::FakeApns`.
    ///
    /// An origin is a scheme and authority, e.g. `http://127.0.0.1:4010`; a
    /// trailing slash is dropped. The client speaks HTTP/2 from the first
    /// byte over `http://` as over `https://`, so a plain-text stand-in must
    /// accept HTTP/2 with prior knowledge. Every request carries the provider
    /// token, so an origin other than Apple's is trusted with it.
    ///
    /// # Errors
    ///
    /// As [`Self::try_new`].
    pub fn with_endpoints(
        key: AppleP8Key,
        topic: impl Into<String>,
        sandbox_origin: impl Into<String>,
        production_origin: impl Into<String>,
    ) -> Result<Self, ApnsError> {
        let topic: String = topic.into().trim().to_owned();
        if topic.is_empty() {
            return Err(ApnsError::MissingTopic);
        }
        let http = Client::builder()
            .http2_prior_knowledge()
            .timeout(ATTEMPT_TIMEOUT)
            .build()
            .map_err(|e| ApnsError::Client(describe_request_error(e)))?;
        Ok(Self {
            http,
            tokens: ProviderTokens::new(key),
            topic,
            sandbox_origin: without_trailing_slash(sandbox_origin.into()),
            production_origin: without_trailing_slash(production_origin.into()),
            retry_delays: RETRY_DELAYS.to_vec(),
        })
    }

    /// The topic every push names: the app's bundle id.
    #[must_use]
    pub fn topic(&self) -> &str {
        &self.topic
    }

    /// Send `notification` to `device_token`, issued in `environment`.
    ///
    /// Never fails as a `Result`: every way a send can end is an
    /// [`ApnsOutcome`], since each asks the caller for a different action.
    pub async fn send(
        &self,
        device_token: &str,
        environment: ApnsEnvironment,
        notification: &ApnsNotification,
    ) -> ApnsOutcome {
        if device_token.is_empty() || !device_token.bytes().all(|b| b.is_ascii_hexdigit()) {
            return ApnsOutcome::DeadToken {
                reason: "BadDeviceToken".to_owned(),
                unregistered_at: None,
            };
        }
        let origin = match environment {
            ApnsEnvironment::Sandbox => &self.sandbox_origin,
            ApnsEnvironment::Production => &self.production_origin,
        };
        let url = format!("{origin}/3/device/{device_token}");

        let mut attempts: u32 = 0;
        // Retries spent on transient failures; the one resend after a token
        // renewal is not one of them.
        let mut retries: usize = 0;
        let mut renewed = false;
        let mut token = match self.tokens.current(Instant::now()) {
            Ok(token) => token,
            Err(e) => return unsignable(&e),
        };
        loop {
            attempts += 1;
            let Some(bearer) = bearer_header(&token) else {
                return ApnsOutcome::ProviderMisconfigured {
                    status: None,
                    reason: "the provider token is not a valid header value".to_owned(),
                };
            };
            let answer = self.post(&url, bearer, notification).await;
            let (verdict, last) = match answer {
                Ok(response) => read_answer(response).await,
                Err(e) => (Verdict::Retry, describe_request_error(e)),
            };
            match verdict {
                Verdict::Done(outcome) => return outcome,
                Verdict::RenewToken if !renewed => {
                    renewed = true;
                    match self.tokens.renew(&token, Instant::now()) {
                        Ok(Renewal::Renewed(next)) => token = next,
                        Ok(Renewal::TooYoung) => {
                            error!(
                                key_id = self.tokens.key_id(),
                                "APNs refused a provider token younger than 20 minutes as \
                                 expired: this host's clock is wrong"
                            );
                            return misconfigured(403, "ExpiredProviderToken");
                        }
                        Err(e) => return unsignable(&e),
                    }
                }
                Verdict::RenewToken => return misconfigured(403, "ExpiredProviderToken"),
                Verdict::Retry => {
                    let Some(delay) = self.retry_delays.get(retries) else {
                        return ApnsOutcome::GaveUp { attempts, last };
                    };
                    retries += 1;
                    let delay = jittered(*delay, getrandom::u32().unwrap_or(u32::MAX / 2));
                    warn!(
                        attempt = attempts,
                        delay_ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
                        last = %last,
                        "APNs send failed transiently; retrying"
                    );
                    time::sleep(delay).await;
                }
            }
        }
    }

    async fn post(
        &self,
        url: &str,
        bearer: HeaderValue,
        notification: &ApnsNotification,
    ) -> Result<Response, reqwest::Error> {
        let mut request = self
            .http
            .post(url)
            .header(AUTHORIZATION, bearer)
            .header("apns-topic", &self.topic)
            .header("apns-push-type", "alert")
            .header("apns-priority", notification.priority().as_header())
            .body(notification.body().to_vec());
        if let Some(id) = notification.id() {
            request = request.header("apns-id", id);
        }
        if let Some(collapse_id) = notification.collapse_id() {
            request = request.header("apns-collapse-id", collapse_id);
        }
        if let Some(expiration) = notification.expiration() {
            request = request.header("apns-expiration", expiration.epoch_seconds().max(0));
        }
        request.send().await
    }
}

/// What to do with one answer.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    /// The send is over.
    Done(ApnsOutcome),
    /// Send again after a wait, while retries remain.
    Retry,
    /// The provider token expired: replace it and send again, once.
    RenewToken,
}

/// The JSON body of an APNs error answer.
#[derive(Deserialize, Default)]
struct ErrorBody {
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    timestamp: Option<i64>,
}

/// Read Apple's answer into a verdict, with a one-line account of it for a
/// [`ApnsOutcome::GaveUp`].
async fn read_answer(response: Response) -> (Verdict, String) {
    let status = response.status();
    if status == StatusCode::OK {
        let apns_id = response
            .headers()
            .get("apns-id")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        return (
            Verdict::Done(ApnsOutcome::Accepted { apns_id }),
            String::new(),
        );
    }
    let body: ErrorBody = response.json().await.unwrap_or_default();
    let reason = body.reason.unwrap_or_default();
    let last = format!("HTTP {} {reason}", status.as_u16());
    (classify(status.as_u16(), &reason, body.timestamp), last)
}

/// The verdict on a non-`200` answer with Apple's `reason` and, for a `410`,
/// its `timestamp` in milliseconds.
fn classify(status: u16, reason: &str, timestamp_ms: Option<i64>) -> Verdict {
    let owned = || reason.to_owned();
    match (status, reason) {
        (410, _) => Verdict::Done(ApnsOutcome::DeadToken {
            reason: owned(),
            unregistered_at: timestamp_ms.and_then(|ms| Timestamp::from_epoch_millis(ms).ok()),
        }),
        (400, "BadDeviceToken" | "DeviceTokenNotForTopic") => {
            Verdict::Done(ApnsOutcome::DeadToken {
                reason: owned(),
                unregistered_at: None,
            })
        }
        (403, "ExpiredProviderToken") => Verdict::RenewToken,
        (403, _) | (400, "BadTopic" | "TopicDisallowed" | "MissingTopic") => {
            Verdict::Done(ApnsOutcome::ProviderMisconfigured {
                status: Some(status),
                reason: owned(),
            })
        }
        (429, "TooManyProviderTokenUpdates") => Verdict::Done(ApnsOutcome::Rejected {
            status,
            reason: owned(),
        }),
        (429 | 500 | 503, _) => Verdict::Retry,
        _ => Verdict::Done(ApnsOutcome::Rejected {
            status,
            reason: owned(),
        }),
    }
}

/// `base` stretched or shrunk by up to 20%, `random` choosing where.
fn jittered(base: Duration, random: u32) -> Duration {
    let unit = f64::from(random) / f64::from(u32::MAX);
    base.mul_f64(0.4f64.mul_add(unit, 0.8))
}

/// The `authorization` header carrying provider token `token`, marked
/// sensitive so no header dump prints it; `None` when the token is not header
/// text.
fn bearer_header(token: &str) -> Option<HeaderValue> {
    let mut bearer = HeaderValue::from_str(&format!("bearer {token}")).ok()?;
    bearer.set_sensitive(true);
    Some(bearer)
}

fn misconfigured(status: u16, reason: &str) -> ApnsOutcome {
    ApnsOutcome::ProviderMisconfigured {
        status: Some(status),
        reason: reason.to_owned(),
    }
}

fn unsignable(error: &AppleKeyError) -> ApnsOutcome {
    ApnsOutcome::ProviderMisconfigured {
        status: None,
        reason: error.to_string(),
    }
}

fn without_trailing_slash(mut origin: String) -> String {
    while origin.ends_with('/') {
        origin.pop();
    }
    origin
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_bearer_carries_the_token_hidden_and_a_token_that_is_not_header_text_is_refused() {
        let bearer = bearer_header("h.p.s").expect("a JWT is header text");
        assert_eq!(bearer, "bearer h.p.s");
        assert!(bearer.is_sensitive(), "the provider token must not print");
        assert_eq!(
            bearer_header("h.p\n.s"),
            None,
            "a newline is not header text"
        );
    }

    #[test]
    fn apples_hosts_are_the_default_origins() {
        // A third-party wire value pinned on purpose: Apple's hosts, fixed by
        // Apple, which every consumer of `ApnsClient::try_new` pushes to.
        assert_eq!(PRODUCTION_ORIGIN, "https://api.push.apple.com");
        assert_eq!(SANDBOX_ORIGIN, "https://api.sandbox.push.apple.com");
    }

    #[test]
    fn the_environment_round_trips_its_lowercase_name() {
        for env in [ApnsEnvironment::Sandbox, ApnsEnvironment::Production] {
            assert_eq!(ApnsEnvironment::parse(env.as_str()), Some(env));
            assert_eq!(serde_json::to_value(env).unwrap(), env.as_str());
            assert_eq!(env.to_string(), env.as_str());
        }
        assert_eq!(ApnsEnvironment::parse("Production"), None);
        assert_eq!(ApnsEnvironment::parse("development"), None);
    }

    #[test]
    fn apples_do_not_retry_list_is_never_retried() {
        for (status, reason) in [
            (400, "BadDeviceToken"),
            (400, "DeviceTokenNotForTopic"),
            (403, "Forbidden"),
            (410, "ExpiredToken"),
            (410, "Unregistered"),
            (413, "PayloadTooLarge"),
        ] {
            assert!(
                matches!(classify(status, reason, None), Verdict::Done(_)),
                "{status} {reason}"
            );
        }
    }

    #[test]
    fn a_dead_token_is_told_apart_from_a_misconfigured_provider() {
        assert_eq!(
            classify(410, "Unregistered", Some(1_800_000_000_123)),
            Verdict::Done(ApnsOutcome::DeadToken {
                reason: "Unregistered".to_owned(),
                unregistered_at: Some(Timestamp::from_epoch_millis(1_800_000_000_123).unwrap()),
            })
        );
        assert_eq!(
            classify(400, "BadDeviceToken", None),
            Verdict::Done(ApnsOutcome::DeadToken {
                reason: "BadDeviceToken".to_owned(),
                unregistered_at: None,
            })
        );
        for (status, reason) in [
            (403, "InvalidProviderToken"),
            (403, "MissingProviderToken"),
            (403, "BadEnvironmentKeyIdInToken"),
            (403, "UnrelatedKeyIdInToken"),
            (403, "Forbidden"),
            (400, "BadTopic"),
            (400, "TopicDisallowed"),
        ] {
            assert_eq!(
                classify(status, reason, None),
                Verdict::Done(misconfigured(status, reason)),
                "{status} {reason}"
            );
        }
    }

    #[test]
    fn transient_answers_retry_and_a_token_update_storm_does_not() {
        for (status, reason) in [
            (429, "TooManyRequests"),
            (500, "InternalServerError"),
            (503, "ServiceUnavailable"),
            (503, "Shutdown"),
        ] {
            assert_eq!(classify(status, reason, None), Verdict::Retry, "{reason}");
        }
        assert_eq!(
            classify(429, "TooManyProviderTokenUpdates", None),
            Verdict::Done(ApnsOutcome::Rejected {
                status: 429,
                reason: "TooManyProviderTokenUpdates".to_owned()
            })
        );
        assert_eq!(
            classify(403, "ExpiredProviderToken", None),
            Verdict::RenewToken
        );
        assert_eq!(
            classify(400, "BadExpirationDate", None),
            Verdict::Done(ApnsOutcome::Rejected {
                status: 400,
                reason: "BadExpirationDate".to_owned()
            })
        );
    }

    #[test]
    fn the_retry_waits_are_half_two_and_five_seconds_within_twenty_percent() {
        assert_eq!(
            RETRY_DELAYS,
            [
                Duration::from_millis(500),
                Duration::from_secs(2),
                Duration::from_secs(5)
            ]
        );
        let base = Duration::from_secs(5);
        assert_eq!(jittered(base, 0), Duration::from_secs(4));
        assert_eq!(jittered(base, u32::MAX), Duration::from_secs(6));
        let mid = jittered(base, u32::MAX / 2);
        assert!(
            mid > Duration::from_millis(4999) && mid < Duration::from_millis(5001),
            "{mid:?}"
        );
        assert_eq!(ATTEMPT_TIMEOUT, Duration::from_secs(10));
    }

    #[cfg(feature = "testkit")]
    mod against_fake_apns {
        use std::net::TcpListener;
        use std::time::{Duration, Instant};

        use crate::apple::tests::generated_p8;
        use crate::apple::AppleP8Key;
        use crate::testkit::{FakeApns, FakeApnsAnswer};

        use super::super::{
            ApnsClient, ApnsEnvironment, ApnsNotification, ApnsOutcome, ApnsPayload,
        };

        const TOKEN: &str = "00fc13adff785122b4ad28809a3420982341241421348097878e577c991de8f0";

        fn client(fake: &FakeApns) -> ApnsClient {
            let key = AppleP8Key::from_pem("TEAM123456", "KEY1234567", &generated_p8()).unwrap();
            let mut client =
                ApnsClient::with_endpoints(key, "ai.dravr.app", fake.origin(), fake.origin())
                    .unwrap();
            client.retry_delays = vec![Duration::ZERO; 3];
            client
        }

        fn alert() -> ApnsNotification {
            ApnsNotification::try_new(&ApnsPayload::alert("T", "B")).unwrap()
        }

        #[tokio::test]
        async fn transient_failures_are_retried_three_times_then_given_up() {
            let fake = FakeApns::start().await.unwrap();
            for _ in 0..4 {
                fake.answer(FakeApnsAnswer::rejected(503, "ServiceUnavailable"));
            }
            let client = client(&fake);
            let outcome = client
                .send(TOKEN, ApnsEnvironment::Production, &alert())
                .await;
            assert_eq!(
                outcome,
                ApnsOutcome::GaveUp {
                    attempts: 4,
                    last: "HTTP 503 ServiceUnavailable".to_owned()
                }
            );
            assert_eq!(fake.requests().len(), 4);
        }

        #[tokio::test]
        async fn a_transient_failure_then_success_is_accepted() {
            let fake = FakeApns::start().await.unwrap();
            fake.answer(FakeApnsAnswer::rejected(429, "TooManyRequests"));
            fake.answer(FakeApnsAnswer::rejected(500, "InternalServerError"));
            let client = client(&fake);
            let outcome = client.send(TOKEN, ApnsEnvironment::Sandbox, &alert()).await;
            assert!(
                matches!(outcome, ApnsOutcome::Accepted { .. }),
                "{outcome:?}"
            );
            assert_eq!(fake.requests().len(), 3);
        }

        #[tokio::test]
        async fn no_answer_at_all_is_retried_then_given_up_without_the_url() {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let closed = format!("http://{}", listener.local_addr().unwrap());
            drop(listener);
            let key = AppleP8Key::from_pem("T", "K", &generated_p8()).unwrap();
            let mut client =
                ApnsClient::with_endpoints(key, "ai.dravr.app", &closed, &closed).unwrap();
            client.retry_delays = vec![Duration::ZERO; 3];
            let ApnsOutcome::GaveUp { attempts, last } = client
                .send(TOKEN, ApnsEnvironment::Production, &alert())
                .await
            else {
                panic!("expected GaveUp");
            };
            assert_eq!(attempts, 4);
            assert!(!last.contains(TOKEN), "{last}");
            assert!(!last.contains("127.0.0.1"), "{last}");
        }

        #[tokio::test]
        async fn an_expired_provider_token_is_re_signed_once_and_the_push_sent_again() {
            let fake = FakeApns::start().await.unwrap();
            let client = client(&fake);
            // Sign the first token, then age it past the 20-minute floor.
            let first = client.tokens.current(Instant::now()).unwrap();
            client
                .tokens
                .backdate(Instant::now().checked_sub(Duration::from_mins(21)).unwrap());
            fake.answer(FakeApnsAnswer::rejected(403, "ExpiredProviderToken"));

            let outcome = client
                .send(TOKEN, ApnsEnvironment::Production, &alert())
                .await;
            assert!(
                matches!(outcome, ApnsOutcome::Accepted { .. }),
                "{outcome:?}"
            );
            let seen = fake.requests();
            assert_eq!(seen.len(), 2);
            assert_eq!(seen[0].bearer(), Some(first.as_str()));
            let signed_at = client.tokens.signed_at().unwrap();
            assert!(
                signed_at.elapsed() < Duration::from_secs(60),
                "re-signed now"
            );
        }

        #[tokio::test]
        async fn a_token_renewal_does_not_spend_a_transient_retry() {
            let fake = FakeApns::start().await.unwrap();
            let client = client(&fake);
            let _ = client.tokens.current(Instant::now()).unwrap();
            client
                .tokens
                .backdate(Instant::now().checked_sub(Duration::from_mins(21)).unwrap());
            fake.answer(FakeApnsAnswer::rejected(403, "ExpiredProviderToken"));
            for _ in 0..4 {
                fake.answer(FakeApnsAnswer::rejected(503, "Shutdown"));
            }
            let outcome = client
                .send(TOKEN, ApnsEnvironment::Production, &alert())
                .await;
            assert_eq!(
                outcome,
                ApnsOutcome::GaveUp {
                    attempts: 5,
                    last: "HTTP 503 Shutdown".to_owned()
                }
            );
        }

        #[tokio::test]
        async fn a_second_expired_answer_is_a_misconfigured_provider() {
            let fake = FakeApns::start().await.unwrap();
            let client = client(&fake);
            let _ = client.tokens.current(Instant::now()).unwrap();
            client
                .tokens
                .backdate(Instant::now().checked_sub(Duration::from_mins(21)).unwrap());
            fake.answer(FakeApnsAnswer::rejected(403, "ExpiredProviderToken"));
            fake.answer(FakeApnsAnswer::rejected(403, "ExpiredProviderToken"));
            let outcome = client
                .send(TOKEN, ApnsEnvironment::Production, &alert())
                .await;
            assert_eq!(
                outcome,
                ApnsOutcome::ProviderMisconfigured {
                    status: Some(403),
                    reason: "ExpiredProviderToken".to_owned()
                }
            );
            assert_eq!(fake.requests().len(), 2);
        }

        #[tokio::test]
        async fn an_expired_answer_to_a_fresh_token_is_a_wrong_clock_not_a_re_sign() {
            let fake = FakeApns::start().await.unwrap();
            let client = client(&fake);
            fake.answer(FakeApnsAnswer::rejected(403, "ExpiredProviderToken"));
            let outcome = client
                .send(TOKEN, ApnsEnvironment::Production, &alert())
                .await;
            assert_eq!(
                outcome,
                ApnsOutcome::ProviderMisconfigured {
                    status: Some(403),
                    reason: "ExpiredProviderToken".to_owned()
                }
            );
            assert_eq!(
                fake.requests().len(),
                1,
                "no second token within 20 minutes"
            );
        }
    }
}
