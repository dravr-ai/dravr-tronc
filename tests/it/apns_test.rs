// ABOUTME: ApnsClient against testkit::FakeApns, through the public surface only
// ABOUTME: Pins the request APNs receives (HTTP/2, path, headers, provider token, payload) and each outcome
//
// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 dravr.ai

//! The retry schedule and the provider-token bounds are tested beside the
//! client, where the waits can be shortened and the token aged; these tests
//! state what Apple receives and what a sender is told.

use std::process::{Command, Stdio};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use dravr_tronc::apple::AppleP8Key;
use dravr_tronc::dates::Timestamp;
use dravr_tronc::notifications::apns::{
    ApnsClient, ApnsEnvironment, ApnsNotification, ApnsOutcome, ApnsPayload, ApnsPriority,
};
use dravr_tronc::testkit::{FakeApns, FakeApnsAnswer};
use jsonwebtoken::{decode_header, Algorithm, DecodingKey, Validation};
use serde_json::{json, Value};

const TOKEN: &str = "00fc13adff785122b4ad28809a3420982341241421348097878e577c991de8f0";
const TOPIC: &str = "ai.dravr.app";

/// A fresh P-256 key as Apple's `.p8` holds it, and its public half as PEM.
fn p8() -> (String, String) {
    use std::io::Write;

    let private = Command::new("openssl")
        .args([
            "genpkey",
            "-algorithm",
            "EC",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
        ])
        .output()
        .unwrap();
    assert!(private.status.success());
    let mut public = Command::new("openssl")
        .args(["pkey", "-pubout"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    public
        .stdin
        .as_mut()
        .unwrap()
        .write_all(&private.stdout)
        .unwrap();
    let public = public.wait_with_output().unwrap();
    assert!(public.status.success());
    (
        String::from_utf8(private.stdout).unwrap(),
        String::from_utf8(public.stdout).unwrap(),
    )
}

async fn setup() -> (FakeApns, ApnsClient, String) {
    let fake = FakeApns::start().await.unwrap();
    let (private, public) = p8();
    let key = AppleP8Key::from_pem("TEAM123456", "KEY1234567", &private).unwrap();
    let client = ApnsClient::with_endpoints(key, TOPIC, fake.origin(), fake.origin()).unwrap();
    (fake, client, public)
}

fn alert() -> ApnsNotification {
    ApnsNotification::try_new(&ApnsPayload::alert("Check-in", "How are you today?")).unwrap()
}

#[tokio::test]
async fn a_push_is_an_http2_post_to_the_device_path_with_apples_headers() {
    use base64::Engine;

    let (fake, client, public) = setup().await;
    let payload = ApnsPayload::alert("Check-in", "How are you today?")
        .category("check_in")
        .data("dravr", json!({ "v": "1", "event": "check_in" }));
    let expires = Timestamp::from_epoch_seconds(1_900_000_000).unwrap();
    let notification = ApnsNotification::try_new(&payload)
        .unwrap()
        .with_id("123e4567-e89b-12d3-a456-4266554400a0")
        .unwrap()
        .with_collapse_id("check_in:2026-12-08")
        .unwrap()
        .expires_at(expires)
        .with_priority(ApnsPriority::PowerConsidered);

    let outcome = client
        .send(TOKEN, ApnsEnvironment::Sandbox, &notification)
        .await;
    assert_eq!(
        outcome,
        ApnsOutcome::Accepted {
            apns_id: Some("123e4567-e89b-12d3-a456-4266554400a0".to_owned())
        }
    );

    let seen = fake.requests();
    assert_eq!(seen.len(), 1);
    let push = &seen[0];
    assert_eq!(push.method, "POST");
    assert_eq!(push.device_token(), Some(TOKEN));
    assert_eq!(push.header("apns-topic"), Some(TOPIC));
    assert_eq!(push.header("apns-push-type"), Some("alert"));
    assert_eq!(push.header("apns-priority"), Some("5"));
    assert_eq!(push.header("apns-expiration"), Some("1900000000"));
    assert_eq!(push.header("apns-collapse-id"), Some("check_in:2026-12-08"));
    assert_eq!(
        push.header("apns-id"),
        Some("123e4567-e89b-12d3-a456-4266554400a0")
    );
    assert_eq!(
        push.body,
        json!({
            "aps": { "alert": { "title": "Check-in", "body": "How are you today?" }, "category": "check_in" },
            "dravr": { "v": "1", "event": "check_in" }
        })
    );

    // The provider token: ES256 under the key id, {iss: team, iat}, and it
    // verifies against the key's public half.
    let jwt = push.bearer().unwrap();
    let header = decode_header(jwt).unwrap();
    assert_eq!(header.alg, Algorithm::ES256);
    assert_eq!(header.kid.as_deref(), Some("KEY1234567"));
    let mut validation = Validation::new(Algorithm::ES256);
    validation.required_spec_claims.clear();
    validation.validate_exp = false;
    let claims = jsonwebtoken::decode::<Value>(
        jwt,
        &DecodingKey::from_ec_pem(public.as_bytes()).unwrap(),
        &validation,
    )
    .unwrap()
    .claims;
    assert_eq!(claims["iss"], "TEAM123456");
    let iat = claims["iat"].as_i64().unwrap();
    assert!((Timestamp::now().epoch_seconds() - iat).abs() <= 5);
    let raw: Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(jwt.split('.').nth(1).unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(raw.as_object().unwrap().len(), 2, "only iss and iat: {raw}");
}

#[tokio::test]
async fn the_defaults_send_immediately_with_no_optional_header_and_apns_assigns_the_id() {
    let (fake, client, _) = setup().await;
    let ApnsOutcome::Accepted { apns_id } = client
        .send(TOKEN, ApnsEnvironment::Production, &alert())
        .await
    else {
        panic!("expected Accepted");
    };
    assert_eq!(apns_id.as_deref().map(str::len), Some(36));
    let push = &fake.requests()[0];
    assert_eq!(push.header("apns-priority"), Some("10"));
    for absent in ["apns-id", "apns-collapse-id", "apns-expiration"] {
        assert_eq!(push.header(absent), None, "{absent}");
    }
}

#[tokio::test]
async fn the_provider_token_is_reused_across_pushes() {
    let (fake, client, _) = setup().await;
    for _ in 0..3 {
        let outcome = client
            .send(TOKEN, ApnsEnvironment::Production, &alert())
            .await;
        assert!(matches!(outcome, ApnsOutcome::Accepted { .. }));
    }
    let seen = fake.requests();
    assert_eq!(seen.len(), 3);
    assert!(seen.iter().all(|p| p.bearer() == seen[0].bearer()));
}

#[tokio::test]
async fn an_unregistered_token_is_dead_as_of_apples_timestamp() {
    let (fake, client, _) = setup().await;
    let at = Timestamp::from_epoch_millis(1_800_000_000_123).unwrap();
    fake.answer(FakeApnsAnswer::unregistered(at));
    let outcome = client
        .send(TOKEN, ApnsEnvironment::Production, &alert())
        .await;
    assert_eq!(
        outcome,
        ApnsOutcome::DeadToken {
            reason: "Unregistered".to_owned(),
            unregistered_at: Some(at),
        }
    );
    assert_eq!(fake.requests().len(), 1, "a dead token is never retried");
}

#[tokio::test]
async fn a_bad_device_token_is_dead_and_never_tried_in_the_other_environment() {
    let (fake, client, _) = setup().await;
    fake.answer(FakeApnsAnswer::rejected(400, "BadDeviceToken"));
    let outcome = client
        .send(TOKEN, ApnsEnvironment::Production, &alert())
        .await;
    assert_eq!(
        outcome,
        ApnsOutcome::DeadToken {
            reason: "BadDeviceToken".to_owned(),
            unregistered_at: None,
        }
    );
    assert_eq!(fake.requests().len(), 1);
}

#[tokio::test]
async fn a_token_that_is_not_hex_is_dead_without_a_request() {
    let (fake, client, _) = setup().await;
    for bad in ["", "zz", "abcd/../../x", "abcd?x=1"] {
        let outcome = client
            .send(bad, ApnsEnvironment::Production, &alert())
            .await;
        assert_eq!(
            outcome,
            ApnsOutcome::DeadToken {
                reason: "BadDeviceToken".to_owned(),
                unregistered_at: None,
            },
            "{bad}"
        );
    }
    assert_eq!(fake.requests().len(), 0);
}

#[tokio::test]
async fn a_key_or_topic_apns_refuses_is_a_misconfigured_provider() {
    let (fake, client, _) = setup().await;
    for reason in ["InvalidProviderToken", "BadEnvironmentKeyIdInToken"] {
        fake.answer(FakeApnsAnswer::rejected(403, reason));
        assert_eq!(
            client
                .send(TOKEN, ApnsEnvironment::Production, &alert())
                .await,
            ApnsOutcome::ProviderMisconfigured {
                status: Some(403),
                reason: reason.to_owned()
            }
        );
    }
    fake.answer(FakeApnsAnswer::rejected(400, "TopicDisallowed"));
    assert_eq!(
        client
            .send(TOKEN, ApnsEnvironment::Production, &alert())
            .await,
        ApnsOutcome::ProviderMisconfigured {
            status: Some(400),
            reason: "TopicDisallowed".to_owned()
        }
    );
    assert_eq!(fake.requests().len(), 3);
}

#[tokio::test]
async fn any_other_refusal_is_rejected_and_not_retried() {
    let (fake, client, _) = setup().await;
    fake.answer(FakeApnsAnswer::rejected(413, "PayloadTooLarge"));
    assert_eq!(
        client
            .send(TOKEN, ApnsEnvironment::Production, &alert())
            .await,
        ApnsOutcome::Rejected {
            status: 413,
            reason: "PayloadTooLarge".to_owned()
        }
    );
    assert_eq!(fake.requests().len(), 1);
}

#[tokio::test]
async fn the_fake_refuses_http_1_1() {
    let (fake, _, _) = setup().await;
    let response = reqwest::Client::builder()
        .http1_only()
        .build()
        .unwrap()
        .post(format!("{}/3/device/{TOKEN}", fake.origin()))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 505);
    assert_eq!(fake.requests().len(), 0);
}

#[test]
fn a_blank_topic_is_refused_at_construction() {
    let (private, _) = p8();
    let key = AppleP8Key::from_pem("T", "K", &private).unwrap();
    assert!(ApnsClient::with_endpoints(key.clone(), "  ", "http://x", "http://y").is_err());
    let client = ApnsClient::try_new(key, " ai.dravr.app ").unwrap();
    assert_eq!(client.topic(), "ai.dravr.app");
}
