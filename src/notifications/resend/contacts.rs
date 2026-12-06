// ABOUTME: Resend contacts — create, update and delete a team's global contact, and add it to a segment
// ABOUTME: A contact's `unsubscribed` is global: true keeps every broadcast from reaching it
//
// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 dravr.ai

//! Resend's contacts are global to the team, and belong to segments (what
//! Resend called audiences before). A contact is addressed by its id or by its
//! email address, interchangeably, in every path that names one.

use std::collections::BTreeMap;

use reqwest::Method;
use serde::{Deserialize, Serialize};

use super::{path_segment, ResendClient, ResendError, ResendId, ResendObject};

/// Resend's contacts path.
const CONTACTS_PATH: &str = "/contacts";

/// A contact to create.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ResendContact {
    /// The contact's email address.
    pub email: String,
    /// The contact's first name, which a broadcast reads as
    /// `{{{contact.first_name}}}`.
    pub first_name: Option<String>,
    /// The contact's last name.
    pub last_name: Option<String>,
    /// Whether the contact is unsubscribed from every broadcast. `None` leaves
    /// Resend's default (subscribed).
    pub unsubscribed: Option<bool>,
    /// Custom properties by key, e.g. `locale`.
    pub properties: BTreeMap<String, String>,
    /// The segments the contact joins, by id.
    pub segment_ids: Vec<String>,
}

impl ResendContact {
    /// A contact for `email`, with nothing else set.
    pub fn new(email: impl Into<String>) -> Self {
        Self {
            email: email.into(),
            first_name: None,
            last_name: None,
            unsubscribed: None,
            properties: BTreeMap::new(),
            segment_ids: Vec::new(),
        }
    }

    /// This contact with `first_name`.
    pub fn with_first_name(mut self, first_name: impl Into<String>) -> Self {
        self.first_name = Some(first_name.into());
        self
    }

    /// This contact with `last_name`.
    pub fn with_last_name(mut self, last_name: impl Into<String>) -> Self {
        self.last_name = Some(last_name.into());
        self
    }

    /// This contact, unsubscribed from every broadcast or not.
    pub fn with_unsubscribed(mut self, unsubscribed: bool) -> Self {
        self.unsubscribed = Some(unsubscribed);
        self
    }

    /// This contact with the custom property `key = value`.
    pub fn with_property(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.properties.insert(key.into(), value.into());
        self
    }

    /// This contact, also joining the segment `segment_id`.
    pub fn with_segment(mut self, segment_id: impl Into<String>) -> Self {
        self.segment_ids.push(segment_id.into());
        self
    }
}

/// The changes to make to a contact. A field left `None` (or a property not
/// named) keeps what the contact holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ResendContactUpdate {
    /// The contact's new first name.
    pub first_name: Option<String>,
    /// The contact's new last name.
    pub last_name: Option<String>,
    /// Whether the contact is now unsubscribed from every broadcast.
    pub unsubscribed: Option<bool>,
    /// Custom properties to set, by key.
    pub properties: BTreeMap<String, String>,
}

impl ResendContactUpdate {
    /// An update that changes nothing yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// This update, setting the first name to `first_name`.
    pub fn with_first_name(mut self, first_name: impl Into<String>) -> Self {
        self.first_name = Some(first_name.into());
        self
    }

    /// This update, setting the last name to `last_name`.
    pub fn with_last_name(mut self, last_name: impl Into<String>) -> Self {
        self.last_name = Some(last_name.into());
        self
    }

    /// This update, unsubscribing the contact from every broadcast or
    /// subscribing it again.
    pub fn with_unsubscribed(mut self, unsubscribed: bool) -> Self {
        self.unsubscribed = Some(unsubscribed);
        self
    }

    /// This update, setting the custom property `key` to `value`.
    pub fn with_property(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.properties.insert(key.into(), value.into());
        self
    }
}

/// What Resend answers a deleted contact with.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[non_exhaustive]
pub struct ResendContactDeleted {
    /// `"contact"`.
    pub object: String,
    /// The deleted contact's id.
    pub contact: String,
    /// Whether the contact was deleted.
    pub deleted: bool,
}

/// One segment a created contact joins, as Resend's `segments` array holds it.
#[derive(Serialize)]
struct SegmentRef<'a> {
    id: &'a str,
}

/// The JSON Resend's create- and update-contact endpoints take: only the
/// fields the caller set.
#[derive(Serialize)]
struct ContactPayload<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    email: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    first_name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    unsubscribed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    properties: Option<&'a BTreeMap<String, String>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    segments: Vec<SegmentRef<'a>>,
}

impl<'a> ContactPayload<'a> {
    fn create(contact: &'a ResendContact) -> Self {
        Self {
            email: Some(&contact.email),
            first_name: contact.first_name.as_deref(),
            last_name: contact.last_name.as_deref(),
            unsubscribed: contact.unsubscribed,
            properties: (!contact.properties.is_empty()).then_some(&contact.properties),
            segments: contact
                .segment_ids
                .iter()
                .map(|id| SegmentRef { id })
                .collect(),
        }
    }

    fn update(update: &'a ResendContactUpdate) -> Self {
        Self {
            email: None,
            first_name: update.first_name.as_deref(),
            last_name: update.last_name.as_deref(),
            unsubscribed: update.unsubscribed,
            properties: (!update.properties.is_empty()).then_some(&update.properties),
            segments: Vec::new(),
        }
    }
}

/// The path of the contact `id_or_email`.
fn contact_path(id_or_email: &str) -> String {
    format!("{CONTACTS_PATH}/{}", path_segment(id_or_email))
}

impl ResendClient {
    /// Create `contact` (`POST /contacts`).
    ///
    /// # Errors
    ///
    /// [`ResendError::Transport`] when the request could not be made,
    /// [`ResendError::Api`] for a non-success answer that retrying a `429` did
    /// not cure, and [`ResendError::Decode`] for a success answer that is not
    /// `{object, id}`.
    pub async fn create_contact(
        &self,
        contact: &ResendContact,
    ) -> Result<ResendObject, ResendError> {
        self.call(
            &Method::POST,
            CONTACTS_PATH,
            Some(&ContactPayload::create(contact)),
        )
        .await
    }

    /// Apply `update` to the contact `id_or_email`, a contact id or an email
    /// address (`PATCH /contacts/{id_or_email}`).
    ///
    /// # Errors
    ///
    /// As [`create_contact`](Self::create_contact).
    pub async fn update_contact(
        &self,
        id_or_email: &str,
        update: &ResendContactUpdate,
    ) -> Result<ResendObject, ResendError> {
        self.call(
            &Method::PATCH,
            &contact_path(id_or_email),
            Some(&ContactPayload::update(update)),
        )
        .await
    }

    /// Delete the contact `id_or_email`, a contact id or an email address
    /// (`DELETE /contacts/{id_or_email}`).
    ///
    /// # Errors
    ///
    /// As [`create_contact`](Self::create_contact), the success answer being
    /// `{object, contact, deleted}`.
    pub async fn delete_contact(
        &self,
        id_or_email: &str,
    ) -> Result<ResendContactDeleted, ResendError> {
        self.call(&Method::DELETE, &contact_path(id_or_email), None::<&()>)
            .await
    }

    /// Add the contact `id_or_email`, a contact id or an email address, to the
    /// segment `segment_id` (`POST /contacts/{id_or_email}/segments/{segment_id}`).
    ///
    /// # Errors
    ///
    /// As [`create_contact`](Self::create_contact), the success answer being
    /// `{id}`.
    pub async fn add_contact_to_segment(
        &self,
        id_or_email: &str,
        segment_id: &str,
    ) -> Result<ResendId, ResendError> {
        let path = format!(
            "{}/segments/{}",
            contact_path(id_or_email),
            path_segment(segment_id)
        );
        self.call(&Method::POST, &path, None::<&()>).await
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    use super::*;

    #[test]
    fn a_created_contact_sends_only_the_fields_it_was_given() {
        let bare = ResendContact::new("steve@example.com");
        let sent: Value = serde_json::to_value(ContactPayload::create(&bare)).expect("json"); // Safe: test assertion
        assert_eq!(sent, json!({ "email": "steve@example.com" }));

        let full = ResendContact::new("steve@example.com")
            .with_first_name("Steve")
            .with_last_name("Wozniak")
            .with_unsubscribed(false)
            .with_property("locale", "fr")
            .with_property("role", "athlete")
            .with_segment("seg-1")
            .with_segment("seg-2");
        let sent: Value = serde_json::to_value(ContactPayload::create(&full)).expect("json"); // Safe: test assertion
        assert_eq!(
            sent,
            json!({
                "email": "steve@example.com",
                "first_name": "Steve",
                "last_name": "Wozniak",
                "unsubscribed": false,
                "properties": { "locale": "fr", "role": "athlete" },
                "segments": [{ "id": "seg-1" }, { "id": "seg-2" }],
            })
        );
    }

    #[test]
    fn an_update_sends_only_what_changes_and_never_an_email_or_segments() {
        let empty: Value =
            serde_json::to_value(ContactPayload::update(&ResendContactUpdate::new()))
                .expect("json"); // Safe: test assertion
        assert_eq!(empty, json!({}));

        let unsubscribe = ResendContactUpdate::new()
            .with_unsubscribed(true)
            .with_property("locale", "en");
        let sent: Value = serde_json::to_value(ContactPayload::update(&unsubscribe)).expect("json"); // Safe: test assertion
        assert_eq!(
            sent,
            json!({ "unsubscribed": true, "properties": { "locale": "en" } })
        );
    }

    #[test]
    fn a_contact_path_takes_an_id_or_an_escaped_email() {
        assert_eq!(
            contact_path("479e3145-dd38-476b-932c-529ceb705947"),
            "/contacts/479e3145-dd38-476b-932c-529ceb705947"
        );
        assert_eq!(
            contact_path("steve+news@example.com"),
            "/contacts/steve+news@example.com"
        );
        assert_eq!(
            contact_path("a/b@example.com"),
            "/contacts/a%2Fb@example.com"
        );
    }
}
