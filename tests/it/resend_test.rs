// ABOUTME: ResendClient against a loopback stand-in for Resend's API, through the public surface only
// ABOUTME: Pins each call's method, path and body, the bearer, User-Agent and JSON type, and the 429 retry
//
// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 dravr.ai

//! The stand-in records every request and answers from a script, so each test
//! states what Resend would receive and what the client makes of the answer.
//! The client's HTTP client resolves `api.resend.com` to a closed loopback
//! port, so a call that ignored the origin it was given fails here instead of
//! reaching Resend.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::VecDeque;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, USER_AGENT};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Router;
use dravr_tronc::notifications::{
    ResendBody, ResendBroadcast, ResendClient, ResendContact, ResendContactUpdate, ResendEmail,
    ResendError, ResendListedContact, ResendTopic, ResendTopicSubscription,
};
use reqwest::Client;
use serde_json::{json, Value};
use tokio::net::TcpListener;

const API_KEY: &str = "re_test_key";

/// One request the stand-in received; `path` keeps its query string.
#[derive(Debug, Clone)]
struct Seen {
    method: Method,
    path: String,
    headers: HeaderMap,
    body: Option<Value>,
}

/// One scripted answer.
struct Answer {
    status: u16,
    headers: &'static [(&'static str, &'static str)],
    body: &'static str,
}

const fn ok(body: &'static str) -> Answer {
    Answer {
        status: 200,
        headers: &[],
        body,
    }
}

#[derive(Clone)]
struct StandIn {
    seen: Arc<Mutex<Vec<Seen>>>,
    answers: Arc<Mutex<VecDeque<Answer>>>,
}

impl StandIn {
    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
}

async fn answer_as_resend(
    State(stand_in): State<StandIn>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let body = (!body.is_empty()).then(|| serde_json::from_slice(&body).expect("a JSON body"));
    stand_in.seen.lock().unwrap().push(Seen {
        method,
        path: uri
            .path_and_query()
            .map_or_else(|| uri.path().to_owned(), |p| p.as_str().to_owned()),
        headers,
        body,
    });
    let next = stand_in
        .answers
        .lock()
        .unwrap()
        .pop_front()
        .expect("a request past the scripted answers");
    let mut response = (StatusCode::from_u16(next.status).unwrap(), next.body).into_response();
    for (name, value) in next.headers {
        response
            .headers_mut()
            .insert(*name, HeaderValue::from_static(value));
    }
    response
}

/// A client told to call a stand-in that answers with `answers`, in order.
async fn client_and_stand_in(answers: Vec<Answer>) -> (ResendClient, StandIn) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let stand_in = StandIn {
        seen: Arc::new(Mutex::new(Vec::new())),
        answers: Arc::new(Mutex::new(answers.into())),
    };
    let app = Router::new()
        .fallback(answer_as_resend)
        .with_state(stand_in.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let http = Client::builder()
        .no_proxy()
        .resolve("api.resend.com", SocketAddr::from(([127, 0, 0, 1], 0)))
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let client = ResendClient::with_api_origin(http, API_KEY, format!("http://{addr}/")).unwrap();
    (client, stand_in)
}

/// Every request carries the key as its bearer, a `User-Agent` and one JSON
/// content type.
fn assert_resend_headers(seen: &[Seen]) {
    assert!(!seen.is_empty(), "the stand-in saw no request");
    for request in seen {
        let header = |name: HeaderName| request.headers.get(name).and_then(|v| v.to_str().ok());
        assert_eq!(
            header(AUTHORIZATION),
            Some("Bearer re_test_key"),
            "{request:?}"
        );
        assert!(
            header(USER_AGENT).is_some_and(|ua| ua.starts_with("dravr-tronc/")),
            "Resend refuses a request without a User-Agent: {request:?}"
        );
        assert_eq!(
            request.headers.get_all(CONTENT_TYPE).iter().count(),
            1,
            "{request:?}"
        );
        assert_eq!(
            header(CONTENT_TYPE),
            Some("application/json"),
            "{request:?}"
        );
    }
}

#[tokio::test]
async fn a_contact_is_created_updated_joined_to_a_segment_and_deleted() {
    let (client, stand_in) = client_and_stand_in(vec![
        ok(r#"{"object":"contact","id":"c-1"}"#),
        ok(r#"{"object":"contact","id":"c-1"}"#),
        ok(r#"{"id":"seg-1"}"#),
        ok(r#"{"object":"contact","contact":"c-1","deleted":true}"#),
    ])
    .await;

    let created = client
        .create_contact(
            &ResendContact::new("steve+news@example.com")
                .with_first_name("Steve")
                .with_property("locale", "fr")
                .with_segment("seg-1"),
        )
        .await
        .unwrap();
    assert_eq!(
        (created.object.as_str(), created.id.as_str()),
        ("contact", "c-1")
    );

    let updated = client
        .update_contact(
            "steve+news@example.com",
            &ResendContactUpdate::new().with_unsubscribed(true),
        )
        .await
        .unwrap();
    assert_eq!(updated.id, "c-1");

    let joined = client
        .add_contact_to_segment("steve+news@example.com", "seg-1")
        .await
        .unwrap();
    assert_eq!(joined.id, "seg-1");

    let deleted = client.delete_contact("c-1").await.unwrap();
    assert_eq!(deleted.contact, "c-1");
    assert!(deleted.deleted);

    let seen = stand_in.seen();
    assert_resend_headers(&seen);
    let calls: Vec<(Method, &str, Option<&Value>)> = seen
        .iter()
        .map(|r| (r.method.clone(), r.path.as_str(), r.body.as_ref()))
        .collect();
    assert_eq!(
        calls,
        vec![
            (
                Method::POST,
                "/contacts",
                Some(&json!({
                    "email": "steve+news@example.com",
                    "first_name": "Steve",
                    "properties": { "locale": "fr" },
                    "segments": [{ "id": "seg-1" }],
                }))
            ),
            (
                Method::PATCH,
                "/contacts/steve+news@example.com",
                Some(&json!({ "unsubscribed": true }))
            ),
            (
                Method::POST,
                "/contacts/steve+news@example.com/segments/seg-1",
                None
            ),
            (Method::DELETE, "/contacts/c-1", None),
        ]
    );
}

#[tokio::test]
async fn a_contact_is_created_with_its_topics_and_its_topics_are_read_page_by_page() {
    let (client, stand_in) = client_and_stand_in(vec![
        ok(r#"{"object":"contact","id":"c-1"}"#),
        ok(r#"{"object":"list","has_more":true,"data":[
            {"id":"t-1","name":"Weekly","description":null,"subscription":"opt_in","created_at":"2026-12-07 21:17:42+00"}
        ]}"#),
        ok(r#"{"object":"list","has_more":false,"data":[
            {"id":"t-2","name":"Digest","subscription":"opt_out","created_at":"2026-12-07 21:17:43+00"}
        ]}"#),
        ok(r#"{"object":"list","has_more":true,"data":[]}"#),
    ])
    .await;

    client
        .create_contact(
            &ResendContact::new("steve@example.com")
                .with_segment("seg-fr")
                .with_topic("t-1", ResendTopicSubscription::OptIn),
        )
        .await
        .unwrap();
    let topics = client.contact_topics("steve@example.com").await.unwrap();
    assert_eq!(
        topics,
        vec![
            ResendTopic::new("t-1", ResendTopicSubscription::OptIn),
            ResendTopic::new("t-2", ResendTopicSubscription::OptOut),
        ]
    );
    let endless = client.contact_topics("steve@example.com").await;
    assert!(
        matches!(endless, Err(ResendError::Decode(_))),
        "a page promising more but holding none must end the read: {endless:?}"
    );

    let seen = stand_in.seen();
    assert_resend_headers(&seen);
    let calls: Vec<(Method, &str, Option<&Value>)> = seen
        .iter()
        .map(|r| (r.method.clone(), r.path.as_str(), r.body.as_ref()))
        .collect();
    assert_eq!(
        calls,
        vec![
            (
                Method::POST,
                "/contacts",
                Some(&json!({
                    "email": "steve@example.com",
                    "segments": [{ "id": "seg-fr" }],
                    "topics": [{ "id": "t-1", "subscription": "opt_in" }],
                }))
            ),
            (
                Method::GET,
                "/contacts/steve@example.com/topics?limit=100",
                None
            ),
            (
                Method::GET,
                "/contacts/steve@example.com/topics?limit=100&after=t-1",
                None
            ),
            (
                Method::GET,
                "/contacts/steve@example.com/topics?limit=100",
                None
            ),
        ]
    );
}

#[tokio::test]
async fn contacts_are_listed_page_by_page_and_by_segment() {
    let (client, stand_in) = client_and_stand_in(vec![
        ok(r#"{"object":"list","has_more":true,"data":[
            {"id":"c-1","email":"steve@example.com","first_name":"Steve","last_name":"","created_at":"2026-12-09 18:00:00+00","unsubscribed":false}
        ]}"#),
        ok(r#"{"object":"list","has_more":false,"data":[
            {"id":"c-2","email":"ada@example.com","created_at":"2026-12-09 18:00:01+00","unsubscribed":true}
        ]}"#),
        ok(r#"{"object":"list","has_more":false,"data":[]}"#),
        ok(r#"{"object":"list","has_more":true,"data":[]}"#),
    ])
    .await;

    let all = client.list_contacts(Some("seg-fr")).await.unwrap();
    let ids: Vec<(&str, &str, bool)> = all
        .iter()
        .map(|c: &ResendListedContact| (c.id.as_str(), c.email.as_str(), c.unsubscribed))
        .collect();
    assert_eq!(
        ids,
        vec![
            ("c-1", "steve@example.com", false),
            ("c-2", "ada@example.com", true),
        ],
        "every page's contacts must be returned, in order"
    );
    let none = client.list_contacts(None).await.unwrap();
    assert!(none.is_empty(), "an empty team lists no contact: {none:?}");
    let endless = client.list_contacts(None).await;
    assert!(
        matches!(endless, Err(ResendError::Decode(_))),
        "a page promising more but holding none must end the read: {endless:?}"
    );

    let seen = stand_in.seen();
    assert_resend_headers(&seen);
    let calls: Vec<(Method, &str)> = seen
        .iter()
        .map(|r| (r.method.clone(), r.path.as_str()))
        .collect();
    assert_eq!(
        calls,
        vec![
            (Method::GET, "/contacts?limit=100&segment_id=seg-fr"),
            (
                Method::GET,
                "/contacts?limit=100&segment_id=seg-fr&after=c-1"
            ),
            (Method::GET, "/contacts?limit=100"),
            (Method::GET, "/contacts?limit=100"),
        ],
        "the listing must page by the last id and keep the segment filter"
    );
}

#[tokio::test]
async fn a_broadcast_is_created_then_sent_on_a_schedule_or_now() {
    let (client, stand_in) = client_and_stand_in(vec![
        ok(r#"{"object":"broadcast","id":"b-1"}"#),
        ok(r#"{"id":"b-1"}"#),
        ok(r#"{"id":"b-1"}"#),
    ])
    .await;

    let created = client
        .create_broadcast(
            &ResendBroadcast::new("seg-fr", "Dravr <news@dravr.ai>", "Nouveautés")
                .with_html("<a href=\"{{{RESEND_UNSUBSCRIBE_URL}}}\">x</a>")
                .with_name("2026-W49 fr"),
        )
        .await
        .unwrap();
    assert_eq!(
        (created.object.as_str(), created.id.as_str()),
        ("broadcast", "b-1")
    );

    let scheduled = client
        .send_broadcast("b-1", Some("in 1 min"))
        .await
        .unwrap();
    assert_eq!(scheduled.id, "b-1");
    let now = client.send_broadcast("b-1", None).await.unwrap();
    assert_eq!(now.id, "b-1");

    let seen = stand_in.seen();
    assert_resend_headers(&seen);
    assert_eq!(
        (seen[0].method.clone(), seen[0].path.as_str()),
        (Method::POST, "/broadcasts")
    );
    assert_eq!(
        seen[0].body,
        Some(json!({
            "segment_id": "seg-fr",
            "from": "Dravr <news@dravr.ai>",
            "subject": "Nouveautés",
            "html": "<a href=\"{{{RESEND_UNSUBSCRIBE_URL}}}\">x</a>",
            "name": "2026-W49 fr",
        }))
    );
    assert_eq!(seen[1].path, "/broadcasts/b-1/send");
    assert_eq!(seen[1].body, Some(json!({ "scheduled_at": "in 1 min" })));
    assert_eq!(seen[2].path, "/broadcasts/b-1/send");
    assert_eq!(seen[2].body, Some(json!({})), "no schedule sends now");
}

#[tokio::test]
async fn a_transactional_send_carries_its_headers_and_a_plain_one_none() {
    let (client, stand_in) =
        client_and_stand_in(vec![ok(r#"{"id":"e-1"}"#), ok(r#"{"id":"e-2"}"#)]).await;
    let email = ResendEmail {
        from: "Dravr <news@dravr.ai>".to_owned(),
        to: vec!["steve@example.com".to_owned()],
        subject: "Nouveautés".to_owned(),
        body: ResendBody::Html("<p>hi</p>".to_owned()),
    };

    let receipt = client
        .send_message(
            &email
                .clone()
                .with_header("List-Unsubscribe", "<https://dravr.ai/u/abc>")
                .with_header("List-Unsubscribe-Post", "List-Unsubscribe=One-Click"),
        )
        .await
        .unwrap();
    assert_eq!(receipt.id.as_deref(), Some("e-1"));
    let receipt = client.send_with_receipt(&email).await.unwrap();
    assert_eq!(receipt.id.as_deref(), Some("e-2"));

    let seen = stand_in.seen();
    assert_resend_headers(&seen);
    assert_eq!(
        (seen[0].method.clone(), seen[0].path.as_str()),
        (Method::POST, "/emails")
    );
    assert_eq!(
        seen[0].body,
        Some(json!({
            "from": "Dravr <news@dravr.ai>",
            "to": ["steve@example.com"],
            "subject": "Nouveautés",
            "html": "<p>hi</p>",
            "headers": {
                "List-Unsubscribe": "<https://dravr.ai/u/abc>",
                "List-Unsubscribe-Post": "List-Unsubscribe=One-Click",
            },
        }))
    );
    let plain = seen[1].body.as_ref().unwrap();
    assert!(plain.get("headers").is_none(), "{plain}");
}

#[tokio::test]
async fn a_429_on_a_contact_call_is_waited_out_then_succeeds() {
    let (client, stand_in) = client_and_stand_in(vec![
        Answer {
            status: 429,
            headers: &[("retry-after", "0")],
            body: r#"{"name":"rate_limit_exceeded"}"#,
        },
        ok(r#"{"object":"contact","id":"c-1"}"#),
    ])
    .await;

    let updated = client
        .update_contact("c-1", &ResendContactUpdate::new().with_unsubscribed(false))
        .await
        .unwrap();
    assert_eq!(updated.id, "c-1");

    let seen = stand_in.seen();
    assert_eq!(seen.len(), 2, "the 429 was retried once");
    assert_eq!(
        seen[0].body, seen[1].body,
        "the retry resends the same body"
    );
    assert_resend_headers(&seen);
}

#[tokio::test]
async fn a_refusal_keeps_resends_status_and_body_and_a_malformed_success_is_a_decode_error() {
    let (client, _stand_in) = client_and_stand_in(vec![
        Answer {
            status: 422,
            headers: &[],
            body: r#"{"name":"validation_error"}"#,
        },
        ok(r#"{"unexpected":true}"#),
    ])
    .await;

    assert_eq!(
        client
            .create_contact(&ResendContact::new("not-an-email"))
            .await,
        Err(ResendError::Api {
            status: 422,
            body: r#"{"name":"validation_error"}"#.to_owned(),
        })
    );

    let malformed = client
        .create_contact(&ResendContact::new("steve@example.com"))
        .await;
    match malformed {
        Err(ResendError::Decode(reason)) => {
            assert!(!reason.contains(API_KEY), "{reason}");
            assert!(
                !reason.contains("127.0.0.1"),
                "no URL in the reason: {reason}"
            );
        }
        other => panic!("a success that is not {{object, id}} is a decode error: {other:?}"),
    }
}
