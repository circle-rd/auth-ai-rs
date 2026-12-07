#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! The RFC 8628 device authorization flow against the scripted provider.

mod support;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use auth_ai::{AuthAiError, AuthClientConfig, ErrorCode};
use serde_json::{Value, json};
use support::{CLIENT_ID, ISSUER, MockIdp, auth_with, form_of, respond};

const RESOURCE: &str = "https://relay.test";

fn public_client(idp: &Arc<MockIdp>) -> auth_ai::AuthClient {
    auth_with(
        idp,
        AuthClientConfig::builder(ISSUER, CLIENT_ID, "https://app.test/callback"),
    )
}

fn tokens() -> Value {
    json!({
        "access_token": "access-1",
        "token_type": "Bearer",
        "expires_in": 300,
        "refresh_token": "refresh-1",
        "scope": "gpu:execute"
    })
}

fn code_of(error: &AuthAiError) -> ErrorCode {
    error.code()
}

#[tokio::test(start_paused = true)]
async fn requests_a_code_and_polls_until_approval() {
    let idp = MockIdp::new();
    let polls = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&polls);
    idp.on_token(move |_request| {
        let count = seen.fetch_add(1, Ordering::SeqCst);
        if count == 0 {
            respond(400, &json!({ "error": "authorization_pending" }))
        } else {
            respond(200, &tokens())
        }
    });
    let auth = public_client(&idp);

    let authorization = auth
        .request_device_code(&["gpu:execute"], Some(RESOURCE))
        .await
        .expect("device code");
    assert_eq!(authorization.user_code, "ABCD-EFGH");
    assert_eq!(authorization.verification_uri, format!("{ISSUER}/device"));
    assert_eq!(authorization.interval, 1);
    assert!(authorization.expires_at > 0);

    let tokens = auth
        .poll_device_token(&authorization)
        .await
        .expect("tokens");
    assert_eq!(tokens.access_token.expose_secret(), "access-1");
    assert_eq!(
        tokens
            .refresh_token
            .as_ref()
            .map(auth_ai::SecretString::expose_secret),
        Some("refresh-1")
    );
    assert_eq!(tokens.scope.as_deref(), Some("gpu:execute"));
    assert_eq!(polls.load(Ordering::SeqCst), 2);

    let device_request = &idp.requests_to("/device")[0];
    let form = form_of(device_request);
    assert_eq!(form["scope"], "gpu:execute");
    assert_eq!(form["resource"], RESOURCE);
    let token_request = &idp.requests_to("/token")[0];
    let form = form_of(token_request);
    assert_eq!(
        form["grant_type"],
        "urn:ietf:params:oauth:grant-type:device_code"
    );
    assert_eq!(form["device_code"], "device-secret-123");
    assert_eq!(form["resource"], RESOURCE);
}

#[tokio::test(start_paused = true)]
async fn debug_never_carries_the_device_code() {
    let idp = MockIdp::new();
    idp.on_token(|_| respond(400, &json!({ "error": "access_denied" })));
    let auth = public_client(&idp);
    let authorization = auth
        .request_device_code(&["gpu:execute"], None)
        .await
        .expect("device code");
    let rendered = format!("{authorization:?}");
    assert!(!rendered.contains("device-secret-123"));

    let error = auth
        .poll_device_token(&authorization)
        .await
        .expect_err("denied");
    assert_eq!(code_of(&error), ErrorCode::Oidc005);
    assert!(!format!("{error}").contains("device-secret-123"));
    assert!(!error.to_json().to_string().contains("device-secret-123"));
}

#[tokio::test]
async fn requires_the_device_authorization_endpoint() {
    let idp = MockIdp::new();
    idp.update_metadata(&[("device_authorization_endpoint", Value::Null)]);
    let auth = public_client(&idp);
    let error = auth
        .request_device_code(&["gpu:execute"], None)
        .await
        .expect_err("no endpoint");
    assert_eq!(code_of(&error), ErrorCode::Oidc004);
}

#[tokio::test(start_paused = true)]
async fn maps_terminal_refusals_to_oidc_005() {
    for oauth_error in ["access_denied", "expired_token"] {
        let idp = MockIdp::new();
        idp.on_token(move |_| respond(400, &json!({ "error": oauth_error })));
        let auth = public_client(&idp);
        let authorization = auth
            .request_device_code(&["gpu:execute"], None)
            .await
            .expect("device code");
        let error = auth
            .poll_device_token(&authorization)
            .await
            .expect_err("refused");
        assert_eq!(code_of(&error), ErrorCode::Oidc005);
        assert_eq!(
            error.details().get("oauthError"),
            Some(&auth_ai::DetailValue::from(oauth_error))
        );
    }
}

#[tokio::test(start_paused = true)]
async fn adds_five_seconds_after_slow_down() {
    let idp = MockIdp::new();
    let polls = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&polls);
    idp.on_token(move |_| {
        let count = seen.fetch_add(1, Ordering::SeqCst);
        if count == 0 {
            respond(400, &json!({ "error": "slow_down" }))
        } else {
            respond(200, &tokens())
        }
    });
    let auth = public_client(&idp);
    let authorization = auth
        .request_device_code(&["gpu:execute"], None)
        .await
        .expect("device code");
    let started = tokio::time::Instant::now();
    auth.poll_device_token(&authorization)
        .await
        .expect("tokens after slow_down");
    // 1 s interval, then the documented 5 s slow_down addition.
    assert!(started.elapsed() >= std::time::Duration::from_secs(6));
    assert_eq!(polls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn clamps_an_oversized_expires_in_and_interval() {
    let idp = MockIdp::new();
    idp.on_device(move |_| {
        respond(
            200,
            &json!({
                "device_code": "device-secret-123",
                "user_code": "ABCD-EFGH",
                "verification_uri": "https://idp.test/device",
                "expires_in": 999_999_999u64,
                "interval": 999_999u64
            }),
        )
    });
    let auth = public_client(&idp);
    let authorization = auth
        .request_device_code(&["gpu:execute"], None)
        .await
        .expect("device code");
    assert_eq!(authorization.expires_in, 86_400);
    assert_eq!(authorization.interval, 3_600);
}

#[tokio::test(start_paused = true)]
async fn caps_the_slow_down_growth_at_the_maximum() {
    let idp = MockIdp::new();
    idp.on_device(move |_| {
        respond(
            200,
            &json!({
                "device_code": "device-secret-123",
                "user_code": "ABCD-EFGH",
                "verification_uri": "https://idp.test/device",
                "expires_in": 86_400u64,
                "interval": 3_600u64
            }),
        )
    });
    let polls = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&polls);
    idp.on_token(move |_| {
        let count = seen.fetch_add(1, Ordering::SeqCst);
        if count < 2 {
            respond(400, &json!({ "error": "slow_down" }))
        } else {
            respond(200, &tokens())
        }
    });
    let auth = public_client(&idp);
    let authorization = auth
        .request_device_code(&["gpu:execute"], None)
        .await
        .expect("device code");
    let started = tokio::time::Instant::now();
    auth.poll_device_token(&authorization)
        .await
        .expect("tokens after slow_down");
    // Three polls, each waiting exactly the capped 3600 s.
    assert_eq!(started.elapsed(), std::time::Duration::from_secs(3 * 3600));
}

#[tokio::test(start_paused = true)]
async fn rejects_empty_required_fields_and_invalid_lifetimes() {
    for body in [
        json!({
            "device_code": "",
            "user_code": "ABCD-EFGH",
            "verification_uri": "https://idp.test/device",
            "expires_in": 600,
            "interval": 1
        }),
        json!({
            "device_code": "device-secret-123",
            "user_code": "ABCD-EFGH",
            "verification_uri": "https://idp.test/device",
            "expires_in": 0,
            "interval": 1
        }),
    ] {
        let idp = MockIdp::new();
        idp.on_device(move |_| respond(200, &body));
        let auth = public_client(&idp);
        let error = auth
            .request_device_code(&["gpu:execute"], None)
            .await
            .expect_err("invalid device answer");
        assert_eq!(code_of(&error), ErrorCode::Oidc005);
    }
}

#[tokio::test(start_paused = true)]
async fn stops_at_the_server_lifetime() {
    let idp = MockIdp::new();
    idp.on_device(|_| {
        respond(
            200,
            &json!({
                "device_code": "device-secret-123",
                "user_code": "ABCD-EFGH",
                "verification_uri": "https://idp.test/device",
                "expires_in": 2,
                "interval": 1
            }),
        )
    });
    idp.on_token(|_| respond(400, &json!({ "error": "authorization_pending" })));
    let auth = public_client(&idp);
    let authorization = auth
        .request_device_code(&["gpu:execute"], None)
        .await
        .expect("device code");
    let started = tokio::time::Instant::now();
    let error = auth
        .poll_device_token(&authorization)
        .await
        .expect_err("expired");
    assert_eq!(code_of(&error), ErrorCode::Oidc005);
    assert!(started.elapsed() >= std::time::Duration::from_secs(2));
}

#[tokio::test(start_paused = true)]
async fn a_public_client_sends_no_secret() {
    let idp = MockIdp::new();
    idp.on_token(|_| respond(200, &tokens()));
    let auth = public_client(&idp);
    let authorization = auth
        .request_device_code(&["gpu:execute"], None)
        .await
        .expect("device code");
    auth.poll_device_token(&authorization)
        .await
        .expect("tokens");
    for request in [
        &idp.requests_to("/device")[0],
        &idp.requests_to("/token")[0],
    ] {
        let form = form_of(request);
        assert_eq!(form["client_id"], CLIENT_ID);
        assert!(!form.contains_key("client_secret"));
        assert!(request.header("authorization").is_none());
        assert!(
            !String::from_utf8_lossy(request.body.as_deref().unwrap_or_default())
                .contains("test-secret")
        );
    }
}
