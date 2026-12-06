// ABOUTME: Resend broadcasts — create one to a segment, then send it now or at a scheduled time
// ABOUTME: Its HTML may name {{{RESEND_UNSUBSCRIBE_URL}}} and contact properties, which Resend fills per contact
//
// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 dravr.ai

//! A broadcast goes to every subscribed contact of one segment. Resend fills
//! `{{{RESEND_UNSUBSCRIBE_URL}}}` and contact properties such as
//! `{{{contact.first_name|there}}}` in its HTML per contact, and generates the
//! text body from the HTML when none is given. Open and click tracking are set
//! per sending domain, not per broadcast.

use reqwest::Method;
use serde::Serialize;

use super::{path_segment, ResendClient, ResendError, ResendId, ResendObject};

/// Resend's broadcasts path.
const BROADCASTS_PATH: &str = "/broadcasts";

/// A broadcast to create.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ResendBroadcast {
    /// The segment the broadcast goes to.
    pub segment_id: String,
    /// Sender, e.g. `"Dravr <news@dravr.ai>"`.
    pub from: String,
    /// Subject line.
    pub subject: String,
    /// The HTML body.
    pub html: Option<String>,
    /// The plain-text body. Resend generates it from the HTML when `None`; an
    /// empty string sends none.
    pub text: Option<String>,
    /// Reply-to addresses.
    pub reply_to: Vec<String>,
    /// A name for the broadcast in Resend's dashboard, never shown to a
    /// contact.
    pub name: Option<String>,
    /// The topic whose subscribers alone receive it. Without one, every
    /// subscribed contact of the segment does.
    pub topic_id: Option<String>,
    /// Whether creating the broadcast also sends it (or schedules it, with
    /// [`scheduled_at`](Self::scheduled_at)). A broadcast created unsent is a
    /// draft, sent later with [`ResendClient::send_broadcast`].
    pub send: bool,
    /// When to send it: an ISO 8601 time or Resend's natural language, e.g.
    /// `"in 1 hour"`. Only read when [`send`](Self::send) is set.
    pub scheduled_at: Option<String>,
}

impl ResendBroadcast {
    /// A draft broadcast from `from` to the segment `segment_id`, with no body
    /// yet.
    pub fn new(
        segment_id: impl Into<String>,
        from: impl Into<String>,
        subject: impl Into<String>,
    ) -> Self {
        Self {
            segment_id: segment_id.into(),
            from: from.into(),
            subject: subject.into(),
            html: None,
            text: None,
            reply_to: Vec::new(),
            name: None,
            topic_id: None,
            send: false,
            scheduled_at: None,
        }
    }

    /// This broadcast with the HTML body `html`.
    pub fn with_html(mut self, html: impl Into<String>) -> Self {
        self.html = Some(html.into());
        self
    }

    /// This broadcast with the plain-text body `text`.
    pub fn with_text(mut self, text: impl Into<String>) -> Self {
        self.text = Some(text.into());
        self
    }

    /// This broadcast, also replying to `address`.
    pub fn with_reply_to(mut self, address: impl Into<String>) -> Self {
        self.reply_to.push(address.into());
        self
    }

    /// This broadcast, named `name` in Resend's dashboard.
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    /// This broadcast, going only to the subscribers of the topic `topic_id`.
    pub fn with_topic_id(mut self, topic_id: impl Into<String>) -> Self {
        self.topic_id = Some(topic_id.into());
        self
    }

    /// This broadcast, sent as soon as it is created.
    pub fn send_now(mut self) -> Self {
        self.send = true;
        self.scheduled_at = None;
        self
    }

    /// This broadcast, scheduled when it is created to go out at `when`: an
    /// ISO 8601 time or Resend's natural language.
    pub fn send_at(mut self, when: impl Into<String>) -> Self {
        self.send = true;
        self.scheduled_at = Some(when.into());
        self
    }
}

/// The JSON Resend's create-broadcast endpoint takes.
#[derive(Serialize)]
struct BroadcastPayload<'a> {
    segment_id: &'a str,
    from: &'a str,
    subject: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    html: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    text: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reply_to: Option<&'a [String]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    topic_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    send: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scheduled_at: Option<&'a str>,
}

impl<'a> BroadcastPayload<'a> {
    fn of(broadcast: &'a ResendBroadcast) -> Self {
        Self {
            segment_id: &broadcast.segment_id,
            from: &broadcast.from,
            subject: &broadcast.subject,
            html: broadcast.html.as_deref(),
            text: broadcast.text.as_deref(),
            reply_to: (!broadcast.reply_to.is_empty()).then_some(broadcast.reply_to.as_slice()),
            name: broadcast.name.as_deref(),
            topic_id: broadcast.topic_id.as_deref(),
            send: broadcast.send.then_some(true),
            scheduled_at: broadcast.scheduled_at.as_deref().filter(|_| broadcast.send),
        }
    }
}

/// The JSON Resend's send-broadcast endpoint takes.
#[derive(Serialize)]
struct SendPayload<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    scheduled_at: Option<&'a str>,
}

impl ResendClient {
    /// Create `broadcast` (`POST /broadcasts`): a draft, or sent or scheduled
    /// at once when its [`send`](ResendBroadcast::send) is set.
    ///
    /// # Errors
    ///
    /// [`ResendError::Transport`] when the request could not be made,
    /// [`ResendError::Api`] for a non-success answer that retrying a `429` did
    /// not cure, and [`ResendError::Decode`] for a success answer that is not
    /// `{object, id}`.
    pub async fn create_broadcast(
        &self,
        broadcast: &ResendBroadcast,
    ) -> Result<ResendObject, ResendError> {
        self.call(
            &Method::POST,
            BROADCASTS_PATH,
            Some(&BroadcastPayload::of(broadcast)),
        )
        .await
    }

    /// Send the broadcast `broadcast_id` now, or at `scheduled_at` (an ISO
    /// 8601 time or Resend's natural language) when given
    /// (`POST /broadcasts/{broadcast_id}/send`).
    ///
    /// # Errors
    ///
    /// As [`create_broadcast`](Self::create_broadcast), the success answer
    /// being `{id}`.
    pub async fn send_broadcast(
        &self,
        broadcast_id: &str,
        scheduled_at: Option<&str>,
    ) -> Result<ResendId, ResendError> {
        let path = format!("{BROADCASTS_PATH}/{}/send", path_segment(broadcast_id));
        self.call(&Method::POST, &path, Some(&SendPayload { scheduled_at }))
            .await
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    use super::*;

    fn weekly() -> ResendBroadcast {
        ResendBroadcast::new("seg-fr", "Dravr <news@dravr.ai>", "Nouveautés · semaine 49")
    }

    #[test]
    fn a_draft_sends_only_its_segment_sender_subject_and_what_was_set() {
        let sent: Value = serde_json::to_value(BroadcastPayload::of(&weekly())).expect("json"); // Safe: test assertion
        assert_eq!(
            sent,
            json!({
                "segment_id": "seg-fr",
                "from": "Dravr <news@dravr.ai>",
                "subject": "Nouveautés · semaine 49",
            })
        );

        let full = weekly()
            .with_html("<p>{{{contact.first_name|there}}}</p><a href=\"{{{RESEND_UNSUBSCRIBE_URL}}}\">x</a>")
            .with_text("")
            .with_reply_to("phil@dravr.ai")
            .with_name("2026-W49 fr")
            .with_topic_id("topic-1");
        let sent: Value = serde_json::to_value(BroadcastPayload::of(&full)).expect("json"); // Safe: test assertion
        assert_eq!(
            sent["html"],
            "<p>{{{contact.first_name|there}}}</p><a href=\"{{{RESEND_UNSUBSCRIBE_URL}}}\">x</a>"
        );
        assert_eq!(
            sent["text"], "",
            "an empty text opts out of the generated one"
        );
        assert_eq!(sent["reply_to"], json!(["phil@dravr.ai"]));
        assert_eq!(sent["name"], "2026-W49 fr");
        assert_eq!(sent["topic_id"], "topic-1");
        assert!(sent.get("send").is_none(), "a draft carries no send flag");
        assert!(sent.get("scheduled_at").is_none());
    }

    #[test]
    fn sending_at_creation_sets_send_and_a_schedule_only_with_it() {
        let now: Value =
            serde_json::to_value(BroadcastPayload::of(&weekly().send_now())).expect("json"); // Safe: test assertion
        assert_eq!(now["send"], true);
        assert!(now.get("scheduled_at").is_none());

        let later: Value = serde_json::to_value(BroadcastPayload::of(
            &weekly().send_at("2026-12-07T13:00:00Z"),
        ))
        .expect("json"); // Safe: test assertion
        assert_eq!(later["send"], true);
        assert_eq!(later["scheduled_at"], "2026-12-07T13:00:00Z");

        let mut unsent = weekly();
        unsent.scheduled_at = Some("in 1 hour".to_owned());
        let unsent: Value = serde_json::to_value(BroadcastPayload::of(&unsent)).expect("json"); // Safe: test assertion
        assert!(
            unsent.get("scheduled_at").is_none(),
            "Resend reads a schedule only with send: {unsent}"
        );
    }

    #[test]
    fn the_send_body_is_empty_or_carries_the_schedule() {
        let now: Value = serde_json::to_value(SendPayload { scheduled_at: None }).expect("json"); // Safe: test assertion
        assert_eq!(now, json!({}));
        let later: Value = serde_json::to_value(SendPayload {
            scheduled_at: Some("in 1 min"),
        })
        .expect("json"); // Safe: test assertion
        assert_eq!(later, json!({ "scheduled_at": "in 1 min" }));
    }
}
