// ABOUTME: The APNs alert payload (aps keys hyphenated as Apple spells them) and the request it rides in
// ABOUTME: Encoded and measured once: over 4096 bytes, a collapse id over 64 or a bad apns-id never leaves
//
// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 dravr.ai

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;

use serde::Serialize;
use serde_json::Value;

use crate::dates::Timestamp;

/// The largest payload APNs accepts for anything but a `VoIP` push, in bytes of
/// the JSON as sent ("Sending notification requests to APNs").
pub const MAX_PAYLOAD_BYTES: usize = 4096;

/// The largest `apns-collapse-id` APNs accepts, in bytes.
pub const MAX_COLLAPSE_ID_BYTES: usize = 64;

/// Why an [`ApnsNotification`] could not be built.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ApnsPayloadError {
    /// The encoded payload is over [`MAX_PAYLOAD_BYTES`]; APNs would answer
    /// `413 PayloadTooLarge`.
    TooLarge {
        /// The encoded size in bytes.
        bytes: usize,
    },
    /// A custom key is named `aps`, the one key Apple reserves.
    ReservedKey,
    /// The collapse id is empty or over [`MAX_COLLAPSE_ID_BYTES`].
    BadCollapseId {
        /// Its size in bytes.
        bytes: usize,
    },
    /// The `apns-id` is not a canonical UUID: 32 lowercase hex digits in
    /// groups of 8-4-4-4-12.
    BadId,
    /// The payload did not serialize.
    Encoding(String),
}

impl fmt::Display for ApnsPayloadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge { bytes } => write!(
                f,
                "APNs payload is {bytes} bytes, over the {MAX_PAYLOAD_BYTES}-byte limit"
            ),
            Self::ReservedKey => f.write_str("APNs custom key `aps` is reserved by Apple"),
            Self::BadCollapseId { bytes } => write!(
                f,
                "APNs collapse id is {bytes} bytes; it must be 1 to {MAX_COLLAPSE_ID_BYTES}"
            ),
            Self::BadId => f.write_str("apns-id is not a canonical lowercase UUID"),
            Self::Encoding(reason) => write!(f, "APNs payload did not serialize: {reason}"),
        }
    }
}

impl Error for ApnsPayloadError {}

/// The `alert` dictionary of an `aps`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct Alert {
    title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    subtitle: Option<String>,
    body: String,
}

/// The `aps` dictionary, its keys spelled as Apple spells them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct Aps {
    alert: Alert,
    #[serde(skip_serializing_if = "Option::is_none")]
    sound: Option<String>,
    #[serde(rename = "thread-id", skip_serializing_if = "Option::is_none")]
    thread_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    category: Option<String>,
}

/// An alert a person sees: a title and a body, with the optional `aps` keys
/// a dravr notification uses, and custom keys beside `aps` for the app.
///
/// The text is shown on a lock screen, so it is the caller's to keep free of
/// anything that should not be.
///
/// ```rust
/// use dravr_tronc::notifications::apns::ApnsPayload;
/// use serde_json::json;
///
/// let payload = ApnsPayload::alert("Check-in", "How did you sleep?")
///     .category("check_in")
///     .data("dravr", json!({ "v": "1", "event": "check_in" }));
/// assert_eq!(
///     serde_json::to_value(&payload).unwrap(),
///     json!({
///         "aps": { "alert": { "title": "Check-in", "body": "How did you sleep?" }, "category": "check_in" },
///         "dravr": { "v": "1", "event": "check_in" }
///     })
/// );
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApnsPayload {
    aps: Aps,
    #[serde(flatten)]
    data: BTreeMap<String, Value>,
}

impl ApnsPayload {
    /// An alert showing `title` over `body`.
    #[must_use]
    pub fn alert(title: impl Into<String>, body: impl Into<String>) -> Self {
        Self {
            aps: Aps {
                alert: Alert {
                    title: title.into(),
                    subtitle: None,
                    body: body.into(),
                },
                sound: None,
                thread_id: None,
                category: None,
            },
            data: BTreeMap::new(),
        }
    }

    /// The alert's `subtitle`, shown between its title and body.
    #[must_use]
    pub fn subtitle(mut self, subtitle: impl Into<String>) -> Self {
        self.aps.alert.subtitle = Some(subtitle.into());
        self
    }

    /// The `sound` to play: a file in the app's bundle, or `"default"` for
    /// the system sound. Without one the alert is silent.
    #[must_use]
    pub fn sound(mut self, sound: impl Into<String>) -> Self {
        self.aps.sound = Some(sound.into());
        self
    }

    /// The `thread-id` that groups related notifications on the device.
    #[must_use]
    pub fn thread_id(mut self, thread_id: impl Into<String>) -> Self {
        self.aps.thread_id = Some(thread_id.into());
        self
    }

    /// The `category`: the identifier of a `UNNotificationCategory` the app
    /// registered, whose actions the alert then offers.
    #[must_use]
    pub fn category(mut self, category: impl Into<String>) -> Self {
        self.aps.category = Some(category.into());
        self
    }

    /// A custom key beside `aps`, which the app reads from the notification's
    /// `userInfo`. A key set twice keeps the last value; `aps` itself is
    /// refused by [`ApnsNotification::try_new`].
    #[must_use]
    pub fn data(mut self, key: impl Into<String>, value: impl Into<Value>) -> Self {
        self.data.insert(key.into(), value.into());
        self
    }
}

/// How urgently APNs should deliver: the `apns-priority` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum ApnsPriority {
    /// `10`: send at once. Apple's advice for an alert that needs the
    /// person's action now, and APNs' own default.
    #[default]
    Immediate,
    /// `5`: send when the device's power allows; may be grouped and delivered
    /// in bursts.
    PowerConsidered,
}

impl ApnsPriority {
    /// The header value.
    #[must_use]
    pub const fn as_header(self) -> &'static str {
        match self {
            Self::Immediate => "10",
            Self::PowerConsidered => "5",
        }
    }
}

/// One alert push: the encoded payload and the headers it is sent with.
///
/// The payload is encoded and measured here, once, so an over-size payload
/// is refused before any device is tried.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApnsNotification {
    body: Vec<u8>,
    id: Option<String>,
    collapse_id: Option<String>,
    expiration: Option<Timestamp>,
    priority: ApnsPriority,
}

impl ApnsNotification {
    /// `payload`, encoded, sent at [`ApnsPriority::Immediate`] with no
    /// `apns-id` (APNs assigns one), no collapse id and no expiration (APNs
    /// stores it under its own policy).
    ///
    /// # Errors
    ///
    /// [`ApnsPayloadError::ReservedKey`] when a custom key is `aps`,
    /// [`ApnsPayloadError::TooLarge`] when the encoded payload is over
    /// [`MAX_PAYLOAD_BYTES`].
    pub fn try_new(payload: &ApnsPayload) -> Result<Self, ApnsPayloadError> {
        if payload.data.contains_key("aps") {
            return Err(ApnsPayloadError::ReservedKey);
        }
        let body =
            serde_json::to_vec(payload).map_err(|e| ApnsPayloadError::Encoding(e.to_string()))?;
        if body.len() > MAX_PAYLOAD_BYTES {
            return Err(ApnsPayloadError::TooLarge { bytes: body.len() });
        }
        Ok(Self {
            body,
            id: None,
            collapse_id: None,
            expiration: None,
            priority: ApnsPriority::default(),
        })
    }

    /// Send it under `apns-id` `id`, which APNs echoes in its answer and in
    /// its delivery logs.
    ///
    /// # Errors
    ///
    /// [`ApnsPayloadError::BadId`] unless `id` is a canonical UUID: 32
    /// lowercase hex digits grouped 8-4-4-4-12.
    pub fn with_id(mut self, id: impl Into<String>) -> Result<Self, ApnsPayloadError> {
        let id: String = id.into();
        if !is_canonical_uuid(&id) {
            return Err(ApnsPayloadError::BadId);
        }
        self.id = Some(id);
        Ok(self)
    }

    /// Merge it on the device with any earlier notification carrying the same
    /// `apns-collapse-id`.
    ///
    /// # Errors
    ///
    /// [`ApnsPayloadError::BadCollapseId`] when `collapse_id` is empty or
    /// over [`MAX_COLLAPSE_ID_BYTES`].
    pub fn with_collapse_id(
        mut self,
        collapse_id: impl Into<String>,
    ) -> Result<Self, ApnsPayloadError> {
        let collapse_id: String = collapse_id.into();
        if collapse_id.is_empty() || collapse_id.len() > MAX_COLLAPSE_ID_BYTES {
            return Err(ApnsPayloadError::BadCollapseId {
                bytes: collapse_id.len(),
            });
        }
        self.collapse_id = Some(collapse_id);
        Ok(self)
    }

    /// Stop trying to deliver it at `at` (`apns-expiration`, whole seconds).
    /// APNs honours the date on a best-effort basis: a notification may still
    /// arrive shortly after it.
    #[must_use]
    pub const fn expires_at(mut self, at: Timestamp) -> Self {
        self.expiration = Some(at);
        self
    }

    /// Send it at `priority` instead of [`ApnsPriority::Immediate`].
    #[must_use]
    pub const fn with_priority(mut self, priority: ApnsPriority) -> Self {
        self.priority = priority;
        self
    }

    /// The encoded JSON payload, as sent.
    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// The `apns-id` it is sent under, when one was given.
    #[must_use]
    pub fn id(&self) -> Option<&str> {
        self.id.as_deref()
    }

    /// The `apns-collapse-id`, when one was given.
    #[must_use]
    pub fn collapse_id(&self) -> Option<&str> {
        self.collapse_id.as_deref()
    }

    /// The `apns-expiration`, when one was given.
    #[must_use]
    pub const fn expiration(&self) -> Option<Timestamp> {
        self.expiration
    }

    /// The `apns-priority`.
    #[must_use]
    pub const fn priority(&self) -> ApnsPriority {
        self.priority
    }
}

/// Whether `id` is a canonical UUID: lowercase hex in groups of 8-4-4-4-12.
fn is_canonical_uuid(id: &str) -> bool {
    let groups: Vec<&str> = id.split('-').collect();
    groups.len() == 5
        && groups.iter().zip([8, 4, 4, 4, 12]).all(|(group, len)| {
            group.len() == len
                && group
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn the_aps_keys_are_hyphenated_and_absent_ones_are_left_out() {
        let full = ApnsPayload::alert("T", "B")
            .subtitle("S")
            .sound("default")
            .thread_id("coach")
            .category("coach_decision")
            .data("dravr", json!({ "v": "1" }));
        assert_eq!(
            serde_json::to_value(&full).unwrap(),
            json!({
                "aps": {
                    "alert": { "title": "T", "subtitle": "S", "body": "B" },
                    "sound": "default",
                    "thread-id": "coach",
                    "category": "coach_decision"
                },
                "dravr": { "v": "1" }
            })
        );
        assert_eq!(
            serde_json::to_value(ApnsPayload::alert("T", "B")).unwrap(),
            json!({ "aps": { "alert": { "title": "T", "body": "B" } } })
        );
    }

    #[test]
    fn the_size_limit_is_measured_on_the_encoded_bytes() {
        let overhead = serde_json::to_vec(&ApnsPayload::alert("", ""))
            .unwrap()
            .len();
        let fits = ApnsPayload::alert("", "a".repeat(MAX_PAYLOAD_BYTES - overhead));
        assert_eq!(
            ApnsNotification::try_new(&fits).unwrap().body().len(),
            MAX_PAYLOAD_BYTES
        );

        let over = ApnsPayload::alert("", "a".repeat(MAX_PAYLOAD_BYTES - overhead + 1));
        assert_eq!(
            ApnsNotification::try_new(&over).unwrap_err(),
            ApnsPayloadError::TooLarge {
                bytes: MAX_PAYLOAD_BYTES + 1
            }
        );

        // A two-byte character counts twice, as it does on the wire.
        let wide = ApnsPayload::alert("", "é".repeat((MAX_PAYLOAD_BYTES - overhead) / 2 + 1));
        assert!(matches!(
            ApnsNotification::try_new(&wide),
            Err(ApnsPayloadError::TooLarge { .. })
        ));
    }

    #[test]
    fn a_custom_aps_key_is_refused() {
        let payload = ApnsPayload::alert("T", "B").data("aps", json!({}));
        assert_eq!(
            ApnsNotification::try_new(&payload).unwrap_err(),
            ApnsPayloadError::ReservedKey
        );
    }

    #[test]
    fn the_collapse_id_is_one_to_sixty_four_bytes() {
        let n = || ApnsNotification::try_new(&ApnsPayload::alert("T", "B")).unwrap();
        assert_eq!(
            n().with_collapse_id("c".repeat(64)).unwrap().collapse_id(),
            Some("c".repeat(64).as_str())
        );
        assert_eq!(
            n().with_collapse_id("c".repeat(65)).unwrap_err(),
            ApnsPayloadError::BadCollapseId { bytes: 65 }
        );
        assert_eq!(
            n().with_collapse_id("").unwrap_err(),
            ApnsPayloadError::BadCollapseId { bytes: 0 }
        );
    }

    #[test]
    fn the_apns_id_must_be_a_canonical_lowercase_uuid() {
        let n = || ApnsNotification::try_new(&ApnsPayload::alert("T", "B")).unwrap();
        let id = "123e4567-e89b-12d3-a456-4266554400a0";
        assert_eq!(n().with_id(id).unwrap().id(), Some(id));
        for bad in [
            "123E4567-E89B-12D3-A456-4266554400A0",
            "123e4567e89b12d3a4564266554400a0",
            "123e4567-e89b-12d3-a456-4266554400a",
            "123e4567-e89b-12d3-a456-4266554400ag",
            "",
        ] {
            assert_eq!(
                n().with_id(bad).unwrap_err(),
                ApnsPayloadError::BadId,
                "{bad}"
            );
        }
    }

    #[test]
    fn the_defaults_are_immediate_with_no_optional_header() {
        let n = ApnsNotification::try_new(&ApnsPayload::alert("T", "B")).unwrap();
        assert_eq!(n.priority(), ApnsPriority::Immediate);
        assert_eq!(n.priority().as_header(), "10");
        assert_eq!(ApnsPriority::PowerConsidered.as_header(), "5");
        assert_eq!(
            (n.id(), n.collapse_id(), n.expiration()),
            (None, None, None)
        );
    }
}
