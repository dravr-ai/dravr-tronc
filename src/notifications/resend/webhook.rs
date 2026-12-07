// ABOUTME: Resend webhook verification — the Svix HMAC-SHA256 signature over id, timestamp and raw body
// ABOUTME: Also the event envelope and the contact.* payload, e.g. contact.updated with unsubscribed: true
//
// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 dravr.ai

//! Resend signs its webhooks with Svix. A delivery carries `svix-id`,
//! `svix-timestamp` and `svix-signature`; the signature is the base64
//! HMAC-SHA256 of `{svix-id}.{svix-timestamp}.{raw body}` under the base64 key
//! that follows `whsec_` in the endpoint's signing secret. `svix-signature`
//! holds one or more space-separated `v1,<signature>` entries, any one of
//! which may match. A timestamp more than five minutes from now, either way,
//! is refused so a captured delivery cannot be replayed.
//!
//! Verify against the raw body as received: a body parsed and re-serialised
//! no longer carries the bytes that were signed.

use std::error::Error;
use std::fmt;

use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use base64::Engine as _;
use reqwest::header::HeaderMap;
use ring::hmac;
use serde::Deserialize;
use serde_json::Value;
use subtle::ConstantTimeEq;

use crate::dates::Timestamp;

use super::ResendTopic;

/// The header carrying the delivery's message id.
const SVIX_ID: &str = "svix-id";

/// The header carrying the delivery's send time, in seconds since the epoch.
const SVIX_TIMESTAMP: &str = "svix-timestamp";

/// The header carrying the delivery's signatures.
const SVIX_SIGNATURE: &str = "svix-signature";

/// The prefix of a Svix signing secret; the base64 key follows it.
const SECRET_PREFIX: &str = "whsec_";

/// The version tag of the one signature scheme Svix defines.
const SIGNATURE_VERSION: &str = "v1";

/// How far a delivery's timestamp may be from now, either way, in seconds.
const TIMESTAMP_TOLERANCE_SECS: u64 = 300;

/// Standard base64, read with or without its padding: a secret is written
/// unpadded as often as padded.
const BASE64: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// The `type` of the event Resend sends when a contact changes, e.g. when it
/// unsubscribes through a broadcast's unsubscribe link.
pub const CONTACT_UPDATED_EVENT: &str = "contact.updated";

/// The `type` of the event Resend sends when a contact's topic subscriptions
/// change, e.g. an opt-out on Resend's preferences page.
///
/// Its data is [`ResendContactTopicsEventData`]. Resend sends it for a change
/// to an existing contact's topics, and not for a contact created with them.
pub const CONTACT_TOPICS_UPDATED_EVENT: &str = "contact.topics.updated";

/// Why a webhook delivery was refused.
///
/// No variant carries the signing secret or the body.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ResendWebhookError {
    /// The named Svix header is absent, or not visible ASCII.
    MissingHeader(&'static str),
    /// The signing secret is not base64 (after an optional `whsec_`), or is
    /// empty.
    InvalidSecret,
    /// `svix-timestamp` is not a whole number of seconds since the epoch.
    InvalidTimestamp,
    /// `svix-timestamp` is more than five minutes from now.
    TimestampOutOfTolerance {
        /// How far the timestamp is behind now, in seconds; negative when it
        /// is ahead.
        skew_secs: i64,
    },
    /// No `v1` signature in `svix-signature` matches the delivery.
    InvalidSignature,
}

impl fmt::Display for ResendWebhookError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingHeader(name) => write!(f, "missing webhook header: {name}"),
            Self::InvalidSecret => f.write_str("webhook signing secret is not whsec_ base64"),
            Self::InvalidTimestamp => f.write_str("webhook timestamp is not epoch seconds"),
            Self::TimestampOutOfTolerance { skew_secs } => {
                write!(
                    f,
                    "webhook timestamp is {skew_secs}s from now, past the 300s tolerance"
                )
            }
            Self::InvalidSignature => f.write_str("no webhook signature matches"),
        }
    }
}

impl Error for ResendWebhookError {}

/// The three Svix headers of one delivery, as received.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResendWebhookHeaders<'a> {
    /// `svix-id`.
    pub id: &'a str,
    /// `svix-timestamp`.
    pub timestamp: &'a str,
    /// `svix-signature`.
    pub signature: &'a str,
}

impl<'a> ResendWebhookHeaders<'a> {
    /// The Svix headers of a request.
    ///
    /// # Errors
    ///
    /// [`ResendWebhookError::MissingHeader`] naming the first of `svix-id`,
    /// `svix-timestamp` and `svix-signature` that is absent or not visible
    /// ASCII.
    pub fn from_header_map(headers: &'a HeaderMap) -> Result<Self, ResendWebhookError> {
        let get = |name: &'static str| {
            headers
                .get(name)
                .and_then(|value| value.to_str().ok())
                .ok_or(ResendWebhookError::MissingHeader(name))
        };
        Ok(Self {
            id: get(SVIX_ID)?,
            timestamp: get(SVIX_TIMESTAMP)?,
            signature: get(SVIX_SIGNATURE)?,
        })
    }
}

/// Verify one Resend webhook delivery: `body` exactly as received, its Svix
/// `headers`, the endpoint's signing `secret` (`whsec_<base64>`; the prefix is
/// optional), and `now`, the time the delivery is judged at.
///
/// Pure: `now` is the caller's, so a test can pin it; a handler passes
/// [`Timestamp::now`].
///
/// # Errors
///
/// [`ResendWebhookError::InvalidSecret`] when `secret` does not decode,
/// [`ResendWebhookError::InvalidTimestamp`] or
/// [`ResendWebhookError::TimestampOutOfTolerance`] when the timestamp is not
/// one or is more than five minutes from `now`, and
/// [`ResendWebhookError::InvalidSignature`] when no `v1` signature matches.
pub fn verify_resend_webhook(
    secret: &str,
    headers: &ResendWebhookHeaders<'_>,
    body: &[u8],
    now: Timestamp,
) -> Result<(), ResendWebhookError> {
    let key = signing_key(secret)?;

    let sent_at: i64 = headers
        .timestamp
        .parse()
        .map_err(|_| ResendWebhookError::InvalidTimestamp)?;
    let skew_secs = now.epoch_seconds().saturating_sub(sent_at);
    if skew_secs.unsigned_abs() > TIMESTAMP_TOLERANCE_SECS {
        return Err(ResendWebhookError::TimestampOutOfTolerance { skew_secs });
    }

    let mut signed = hmac::Context::with_key(&key);
    signed.update(headers.id.as_bytes());
    signed.update(b".");
    signed.update(headers.timestamp.as_bytes());
    signed.update(b".");
    signed.update(body);
    let expected = signed.sign();

    // Constant-time per entry, so a forged signature learns nothing from how
    // long its comparison took. Which entry matched is not secret.
    let matches = headers
        .signature
        .split(' ')
        .filter_map(|entry| entry.split_once(','))
        .filter(|(version, _)| *version == SIGNATURE_VERSION)
        .filter_map(|(_, signature)| BASE64.decode(signature).ok())
        .any(|signature| bool::from(signature.as_slice().ct_eq(expected.as_ref())));
    if matches {
        Ok(())
    } else {
        Err(ResendWebhookError::InvalidSignature)
    }
}

/// The HMAC key a signing secret names.
fn signing_key(secret: &str) -> Result<hmac::Key, ResendWebhookError> {
    let encoded = secret.strip_prefix(SECRET_PREFIX).unwrap_or(secret);
    let bytes = BASE64
        .decode(encoded)
        .map_err(|_| ResendWebhookError::InvalidSecret)?;
    if bytes.is_empty() {
        return Err(ResendWebhookError::InvalidSecret);
    }
    Ok(hmac::Key::new(hmac::HMAC_SHA256, &bytes))
}

/// One Resend webhook event: its type, when Resend created it, and its data.
///
/// `data` defaults to raw JSON, so a handler can read `event_type` first and
/// then parse `data` as the type that event carries, e.g.
/// [`ResendContactEventData`] for [`CONTACT_UPDATED_EVENT`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[non_exhaustive]
pub struct ResendWebhookEvent<T = Value> {
    /// The event type, e.g. `"contact.updated"`.
    #[serde(rename = "type")]
    pub event_type: String,
    /// When Resend created the event, as Resend wrote it (ISO 8601).
    pub created_at: String,
    /// The event's data.
    pub data: T,
}

/// The `data` of a `contact.created`, `contact.updated` or `contact.deleted`
/// event.
///
/// Times are kept as Resend wrote them: a delivery whose timestamp format
/// drifted must still deliver its `unsubscribed`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[non_exhaustive]
pub struct ResendContactEventData {
    /// The contact's id.
    pub id: String,
    /// The audience the contact belongs to, which Resend still sends beside
    /// its segments.
    #[serde(default)]
    pub audience_id: Option<String>,
    /// The segments the contact belongs to.
    #[serde(default)]
    pub segment_ids: Vec<String>,
    /// The contact's email address.
    pub email: String,
    /// The contact's first name, when it has one.
    #[serde(default)]
    pub first_name: Option<String>,
    /// The contact's last name, when it has one.
    #[serde(default)]
    pub last_name: Option<String>,
    /// Whether the contact is unsubscribed from every broadcast.
    pub unsubscribed: bool,
    /// When the contact was created (ISO 8601).
    pub created_at: String,
    /// When the contact last changed (ISO 8601).
    pub updated_at: String,
}

/// The `data` of a [`CONTACT_TOPICS_UPDATED_EVENT`]: the contact's address
/// and its topic subscriptions. Resend sends no contact id with it.
///
/// Deliveries can arrive out of order, so a handler that must act on the
/// contact's present state reads it with
/// [`ResendClient::contact_topics`](super::ResendClient::contact_topics)
/// rather than trusting one delivery's `topics`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[non_exhaustive]
pub struct ResendContactTopicsEventData {
    /// The contact's email address.
    pub email: String,
    /// The contact's topic subscriptions, as the event reported them.
    #[serde(default)]
    pub topics: Vec<ResendTopic>,
}

#[cfg(test)]
mod tests {
    use base64::engine::general_purpose::STANDARD;
    use reqwest::header::HeaderValue;
    use serde_json::json;

    use super::super::ResendTopicSubscription;
    use super::*;

    const KEY: &[u8] = b"a 25-byte test signing ke";
    const ID: &str = "msg_2KWPBgLlAfxdpx2AI54pPJ85f4W";
    const BODY: &[u8] = br#"{"type":"contact.updated","data":{"unsubscribed":true}}"#;
    const SENT_AT: i64 = 1_765_000_000;

    fn secret() -> String {
        format!("whsec_{}", STANDARD.encode(KEY))
    }

    /// The `v1,<base64>` entry Svix would send for `id`, `timestamp` and
    /// `body`, computed here rather than copied.
    fn sign(id: &str, timestamp: &str, body: &[u8]) -> String {
        let key = hmac::Key::new(hmac::HMAC_SHA256, KEY);
        let mut content = format!("{id}.{timestamp}.").into_bytes();
        content.extend_from_slice(body);
        format!(
            "v1,{}",
            STANDARD.encode(hmac::sign(&key, &content).as_ref())
        )
    }

    fn at(seconds: i64) -> Timestamp {
        Timestamp::from_epoch_seconds(seconds).expect("timestamp") // Safe: test assertion
    }

    fn verify(signature: &str, body: &[u8], now: i64) -> Result<(), ResendWebhookError> {
        let timestamp = SENT_AT.to_string();
        let headers = ResendWebhookHeaders {
            id: ID,
            timestamp: &timestamp,
            signature,
        };
        verify_resend_webhook(&secret(), &headers, body, at(now))
    }

    #[test]
    fn a_delivery_signed_with_the_secret_verifies() {
        let signature = sign(ID, &SENT_AT.to_string(), BODY);
        assert_eq!(verify(&signature, BODY, SENT_AT), Ok(()));
    }

    #[test]
    fn svix_published_example_verifies_at_its_own_time() {
        // The example on docs.svix.com/receiving/verifying-payloads/how-manual:
        // an independent check that the signed content and key decoding are
        // Svix's, not just self-consistent.
        let headers = ResendWebhookHeaders {
            id: "msg_loFOjxBNrRLzqYUf",
            timestamp: "1731705121",
            signature: "v1,rAvfW3dJ/X/qxhsaXPOyyCGmRKsaKWcsNccKXlIktD0=",
        };
        assert_eq!(
            verify_resend_webhook(
                "whsec_plJ3nmyCDGBKInavdOK15jsl",
                &headers,
                br#"{"event_type":"ping","data":{"success":true}}"#,
                at(1_731_705_121),
            ),
            Ok(())
        );
    }

    #[test]
    fn a_changed_body_or_id_does_not_verify() {
        let signature = sign(ID, &SENT_AT.to_string(), BODY);
        assert_eq!(
            verify(
                &signature,
                br#"{"type":"contact.updated","data":{"unsubscribed":false}}"#,
                SENT_AT
            ),
            Err(ResendWebhookError::InvalidSignature)
        );

        let other_id = sign("msg_other", &SENT_AT.to_string(), BODY);
        assert_eq!(
            verify(&other_id, BODY, SENT_AT),
            Err(ResendWebhookError::InvalidSignature)
        );
    }

    #[test]
    fn any_one_v1_entry_of_several_may_match() {
        let good = sign(ID, &SENT_AT.to_string(), BODY);
        let rotated = format!("v1,c29tZSBvbGQgc2lnbmF0dXJl v1,not-base64! {good}");
        assert_eq!(verify(&rotated, BODY, SENT_AT), Ok(()));
    }

    #[test]
    fn only_v1_entries_are_read() {
        let good = sign(ID, &SENT_AT.to_string(), BODY);
        let unversioned = good.replacen("v1,", "v2,", 1);
        assert_eq!(
            verify(&unversioned, BODY, SENT_AT),
            Err(ResendWebhookError::InvalidSignature)
        );
        assert_eq!(
            verify("", BODY, SENT_AT),
            Err(ResendWebhookError::InvalidSignature)
        );
    }

    #[test]
    fn a_timestamp_past_five_minutes_either_way_is_refused() {
        let signature = sign(ID, &SENT_AT.to_string(), BODY);
        assert_eq!(verify(&signature, BODY, SENT_AT + 300), Ok(()));
        assert_eq!(verify(&signature, BODY, SENT_AT - 300), Ok(()));
        assert_eq!(
            verify(&signature, BODY, SENT_AT + 301),
            Err(ResendWebhookError::TimestampOutOfTolerance { skew_secs: 301 })
        );
        assert_eq!(
            verify(&signature, BODY, SENT_AT - 301),
            Err(ResendWebhookError::TimestampOutOfTolerance { skew_secs: -301 })
        );
    }

    #[test]
    fn a_timestamp_that_is_not_epoch_seconds_is_refused() {
        let headers = ResendWebhookHeaders {
            id: ID,
            timestamp: "2026-12-06T12:00:00Z",
            signature: "v1,AAAA",
        };
        assert_eq!(
            verify_resend_webhook(&secret(), &headers, BODY, at(SENT_AT)),
            Err(ResendWebhookError::InvalidTimestamp)
        );
    }

    #[test]
    fn a_secret_that_is_not_base64_is_refused_and_the_prefix_is_optional() {
        let timestamp = SENT_AT.to_string();
        let signature = sign(ID, &timestamp, BODY);
        let headers = ResendWebhookHeaders {
            id: ID,
            timestamp: &timestamp,
            signature: &signature,
        };
        for bad in ["whsec_", "whsec_not base64!", ""] {
            assert_eq!(
                verify_resend_webhook(bad, &headers, BODY, at(SENT_AT)),
                Err(ResendWebhookError::InvalidSecret),
                "`{bad}` is not a signing secret"
            );
        }
        let unprefixed = STANDARD.encode(KEY);
        assert_eq!(
            verify_resend_webhook(&unprefixed, &headers, BODY, at(SENT_AT)),
            Ok(())
        );
        let unpadded = format!("whsec_{}", unprefixed.trim_end_matches('='));
        assert_eq!(
            verify_resend_webhook(&unpadded, &headers, BODY, at(SENT_AT)),
            Ok(())
        );
    }

    #[test]
    fn the_headers_are_read_from_a_request_and_a_missing_one_is_named() {
        let mut headers = HeaderMap::new();
        headers.insert(SVIX_ID, HeaderValue::from_static("msg_1"));
        headers.insert(SVIX_TIMESTAMP, HeaderValue::from_static("1765000000"));
        assert_eq!(
            ResendWebhookHeaders::from_header_map(&headers),
            Err(ResendWebhookError::MissingHeader("svix-signature"))
        );

        headers.insert(SVIX_SIGNATURE, HeaderValue::from_static("v1,AAAA"));
        assert_eq!(
            ResendWebhookHeaders::from_header_map(&headers),
            Ok(ResendWebhookHeaders {
                id: "msg_1",
                timestamp: "1765000000",
                signature: "v1,AAAA",
            })
        );
    }

    #[test]
    fn a_refusal_names_what_failed_and_never_the_secret() {
        let secret = secret();
        for error in [
            ResendWebhookError::MissingHeader(SVIX_ID),
            ResendWebhookError::InvalidSecret,
            ResendWebhookError::InvalidTimestamp,
            ResendWebhookError::TimestampOutOfTolerance { skew_secs: 400 },
            ResendWebhookError::InvalidSignature,
        ] {
            assert!(!error.to_string().contains(&secret), "{error}");
        }
        assert_eq!(
            ResendWebhookError::TimestampOutOfTolerance { skew_secs: 400 }.to_string(),
            "webhook timestamp is 400s from now, past the 300s tolerance"
        );
    }

    #[test]
    fn a_contact_updated_event_reads_its_unsubscribe() {
        let body = json!({
            "type": "contact.updated",
            "created_at": "2026-12-06T12:00:00.000Z",
            "data": {
                "id": "e169aa45-1ecf-4183-9955-b1499d5701d3",
                "audience_id": "78261eea-8f8b-4381-83c6-79fa7120f1cf",
                "segment_ids": ["78261eea-8f8b-4381-83c6-79fa7120f1cf"],
                "created_at": "2026-11-01T09:00:00.000Z",
                "updated_at": "2026-12-06T12:00:00.000Z",
                "email": "steve.wozniak@gmail.com",
                "first_name": "Steve",
                "unsubscribed": true
            }
        });

        let event: ResendWebhookEvent = serde_json::from_value(body.clone()).expect("event"); // Safe: test assertion
        assert_eq!(event.event_type, CONTACT_UPDATED_EVENT);
        let data: ResendContactEventData = serde_json::from_value(event.data).expect("data"); // Safe: test assertion
        assert!(data.unsubscribed);
        assert_eq!(data.email, "steve.wozniak@gmail.com");
        assert_eq!(data.first_name.as_deref(), Some("Steve"));
        assert_eq!(data.last_name, None, "an absent last name reads as None");
        assert_eq!(
            data.segment_ids,
            vec!["78261eea-8f8b-4381-83c6-79fa7120f1cf"]
        );

        let typed: ResendWebhookEvent<ResendContactEventData> =
            serde_json::from_value(body).expect("typed event"); // Safe: test assertion
        assert_eq!(typed.data.id, "e169aa45-1ecf-4183-9955-b1499d5701d3");
    }

    /// The shape Resend delivered on 2026-12-07 for a `PATCH` of a contact's
    /// topics: an address and the subscriptions, no contact id.
    #[test]
    fn a_contact_topics_updated_event_reads_its_subscriptions() {
        let body = json!({
            "type": "contact.topics.updated",
            "created_at": "2026-12-07T21:26:44.000Z",
            "data": {
                "email": "probe-topics@example.com",
                "topics": [
                    { "id": "791dc64f-cce1-4fbe-be7c-30cc1d6d735b", "subscription": "opt_out" }
                ]
            }
        });

        let event: ResendWebhookEvent<ResendContactTopicsEventData> =
            serde_json::from_value(body).expect("typed event"); // Safe: test assertion
        assert_eq!(event.event_type, CONTACT_TOPICS_UPDATED_EVENT);
        assert_eq!(event.data.email, "probe-topics@example.com");
        assert_eq!(
            event.data.topics,
            vec![ResendTopic::new(
                "791dc64f-cce1-4fbe-be7c-30cc1d6d735b",
                ResendTopicSubscription::OptOut
            )]
        );

        let bare: ResendContactTopicsEventData =
            serde_json::from_value(json!({ "email": "a@example.com" })).expect("bare data"); // Safe: test assertion
        assert!(bare.topics.is_empty(), "absent topics read as none");
    }
}
