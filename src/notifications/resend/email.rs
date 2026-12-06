// ABOUTME: Resend transactional send — POST /emails, with optional custom headers such as List-Unsubscribe
// ABOUTME: ResendEmail is the plain email; ResendMessage adds headers without changing ResendEmail's fields
//
// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 dravr.ai

use std::collections::BTreeMap;

use reqwest::{Method, Response};
use serde::{Deserialize, Serialize};

use super::{ResendClient, ResendError};

/// Resend's send-email path.
const EMAILS_PATH: &str = "/emails";

/// The body of an email.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResendBody {
    /// A plain-text body.
    Text(String),
    /// An HTML body.
    Html(String),
}

/// One email to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResendEmail {
    /// Sender, e.g. `"Dravr <no-reply@dravr.ai>"`.
    pub from: String,
    /// Recipients.
    pub to: Vec<String>,
    /// Subject line.
    pub subject: String,
    /// Body.
    pub body: ResendBody,
}

impl ResendEmail {
    /// This email as a [`ResendMessage`] carrying the custom header `name:
    /// value`, e.g. `List-Unsubscribe`.
    pub fn with_header(self, name: impl Into<String>, value: impl Into<String>) -> ResendMessage {
        ResendMessage::new(self).with_header(name, value)
    }
}

/// An email and the custom headers Resend adds to it.
///
/// Built from a [`ResendEmail`] with [`ResendMessage::new`] or
/// [`ResendEmail::with_header`], and sent with
/// [`ResendClient::send_message`]. Headers are sent as Resend's `headers`
/// object, and only when there is at least one.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ResendMessage {
    /// The email.
    pub email: ResendEmail,
    /// Custom headers by name, e.g. `List-Unsubscribe` and
    /// `List-Unsubscribe-Post`.
    pub headers: BTreeMap<String, String>,
}

impl ResendMessage {
    /// `email` with no custom header.
    pub fn new(email: ResendEmail) -> Self {
        Self {
            email,
            headers: BTreeMap::new(),
        }
    }

    /// This message with the custom header `name: value`, replacing any value
    /// `name` already had.
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.insert(name.into(), value.into());
        self
    }
}

impl From<ResendEmail> for ResendMessage {
    fn from(email: ResendEmail) -> Self {
        Self::new(email)
    }
}

/// The JSON Resend's send-email endpoint takes.
#[derive(Serialize)]
struct Payload<'a> {
    from: &'a str,
    to: &'a [String],
    subject: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    text: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    html: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    headers: Option<&'a BTreeMap<String, String>>,
}

impl<'a> Payload<'a> {
    fn of(email: &'a ResendEmail, headers: &'a BTreeMap<String, String>) -> Self {
        let (text, html) = match &email.body {
            ResendBody::Text(text) => (Some(text.as_str()), None),
            ResendBody::Html(html) => (None, Some(html.as_str())),
        };
        Self {
            from: &email.from,
            to: &email.to,
            subject: &email.subject,
            text,
            html,
            headers: (!headers.is_empty()).then_some(headers),
        }
    }
}

/// What Resend acknowledged for an accepted send.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct ResendReceipt {
    /// The message id Resend assigned — the key its dashboard and its delivery
    /// webhooks use for this email. `None` only when a success answer carried
    /// no readable id; the email was still accepted.
    pub id: Option<String>,
}

/// The body of Resend's success answer.
#[derive(Deserialize)]
struct Accepted {
    id: String,
}

/// The receipt a success answer carries; an unreadable id still means the
/// email was accepted.
async fn receipt_of(response: Response) -> ResendReceipt {
    let id = response.json::<Accepted>().await.ok().map(|a| a.id);
    ResendReceipt { id }
}

impl ResendClient {
    /// Send `email`, retrying a `429` after the reset Resend advertises.
    ///
    /// Up to three retries, each after the `Retry-After` or `RateLimit-Reset`
    /// the `429` carried (one second when it carried neither, never less than
    /// 200ms). A reset longer than five seconds is a daily or monthly cap, and
    /// the send fails at once instead of waiting it out.
    ///
    /// # Errors
    ///
    /// [`ResendError::Transport`] when the request could not be made, and
    /// [`ResendError::Api`] for a non-success answer that retrying did not cure.
    pub async fn send(&self, email: &ResendEmail) -> Result<(), ResendError> {
        self.send_with_receipt(email).await.map(|_| ())
    }

    /// [`send`](Self::send), returning what Resend acknowledged — the message
    /// id a host logs so one send can be found in Resend's dashboard.
    ///
    /// # Errors
    ///
    /// As [`send`](Self::send).
    pub async fn send_with_receipt(
        &self,
        email: &ResendEmail,
    ) -> Result<ResendReceipt, ResendError> {
        self.post_email(&Payload::of(email, &BTreeMap::new())).await
    }

    /// Send `message`: its email with its custom headers, under the same
    /// `429` retry policy as [`send`](Self::send).
    ///
    /// # Errors
    ///
    /// As [`send`](Self::send).
    pub async fn send_message(
        &self,
        message: &ResendMessage,
    ) -> Result<ResendReceipt, ResendError> {
        self.post_email(&Payload::of(&message.email, &message.headers))
            .await
    }

    /// POST `payload` to `/emails` and read the receipt.
    async fn post_email(&self, payload: &Payload<'_>) -> Result<ResendReceipt, ResendError> {
        let response = self
            .execute(&Method::POST, EMAILS_PATH, Some(payload))
            .await?;
        Ok(receipt_of(response).await)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    use super::*;

    fn alert() -> ResendEmail {
        ResendEmail {
            from: "Alerts <alerts@dravr.ai>".to_owned(),
            to: vec!["a@dravr.ai".to_owned(), "b@dravr.ai".to_owned()],
            subject: "ERROR in svc".to_owned(),
            body: ResendBody::Text("stack".to_owned()),
        }
    }

    fn answer(body: &'static str) -> Response {
        Response::from(
            http::Response::builder()
                .status(200)
                .body(body)
                .expect("response"), // Safe: test assertion
        )
    }

    #[test]
    fn the_payload_carries_exactly_one_body_kind() {
        let mut email = alert();
        let none = BTreeMap::new();
        let text: Value = serde_json::to_value(Payload::of(&email, &none)).expect("json"); // Safe: test assertion
        assert_eq!(
            text,
            json!({
                "from": "Alerts <alerts@dravr.ai>",
                "to": ["a@dravr.ai", "b@dravr.ai"],
                "subject": "ERROR in svc",
                "text": "stack",
            })
        );

        email.body = ResendBody::Html("<p>code</p>".to_owned());
        let html: Value = serde_json::to_value(Payload::of(&email, &none)).expect("json"); // Safe: test assertion
        assert_eq!(html["html"], "<p>code</p>");
        assert!(html.get("text").is_none());
    }

    #[test]
    fn headers_are_sent_as_one_object_and_only_when_there_is_one() {
        let message = alert()
            .with_header("List-Unsubscribe", "<https://dravr.ai/u/abc>")
            .with_header("List-Unsubscribe-Post", "List-Unsubscribe=One-Click");
        let sent: Value =
            serde_json::to_value(Payload::of(&message.email, &message.headers)).expect("json"); // Safe: test assertion
        assert_eq!(
            sent["headers"],
            json!({
                "List-Unsubscribe": "<https://dravr.ai/u/abc>",
                "List-Unsubscribe-Post": "List-Unsubscribe=One-Click",
            })
        );

        let plain = ResendMessage::from(alert());
        let sent: Value =
            serde_json::to_value(Payload::of(&plain.email, &plain.headers)).expect("json"); // Safe: test assertion
        assert!(
            sent.get("headers").is_none(),
            "no header means no headers key: {sent}"
        );
    }

    #[test]
    fn a_later_header_of_the_same_name_replaces_the_earlier() {
        let message = ResendMessage::new(alert())
            .with_header("X-Entity-Ref-ID", "1")
            .with_header("X-Entity-Ref-ID", "2");
        assert_eq!(message.headers.len(), 1);
        assert_eq!(message.headers["X-Entity-Ref-ID"], "2");
    }

    #[tokio::test]
    async fn a_success_without_a_readable_id_is_still_a_success() {
        assert_eq!(
            receipt_of(answer("not json")).await,
            ResendReceipt { id: None }
        );
        assert_eq!(
            receipt_of(answer(r#"{"id":"e-1"}"#)).await,
            ResendReceipt {
                id: Some("e-1".to_owned())
            }
        );
    }
}
