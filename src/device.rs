//! OAuth 2.0 Device Authorization Grant (RFC 8628) for public clients.

use std::fmt;
use std::time::Duration;

use serde::Deserialize;

use crate::error::{AuthAiError, ErrorCode, Result};
use crate::provider::Provider;
use crate::secret::SecretString;
use crate::token_endpoint::{ProviderEndpoints, TokenResponse, to_token_set};
use crate::types::TokenSet;
use crate::util::now_unix_f64;

/// The `grant_type` of the device flow.
pub(crate) const DEVICE_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:device_code";
const DEFAULT_INTERVAL_SECONDS: u64 = 5;
const SLOW_DOWN_ADDITION_SECONDS: u64 = 5;
const MAX_INTERVAL_SECONDS: u64 = 3_600;
const MAX_EXPIRES_IN_SECONDS: u64 = 86_400;

#[derive(Deserialize)]
struct DeviceAuthorizationResponse {
    device_code: String,
    user_code: String,
    verification_uri: String,
    #[serde(default)]
    verification_uri_complete: Option<String>,
    expires_in: i64,
    #[serde(default)]
    interval: Option<u64>,
}

#[derive(Deserialize)]
struct ErrorResponse {
    #[serde(default)]
    error: Option<String>,
}

/// What the user approves.
///
/// The device code is a private field: it never appears in `Debug`, an error or
/// a serialized value.
#[derive(Clone)]
pub struct DeviceAuthorization {
    /// The short code the user types on the verification page.
    pub user_code: String,
    /// Where the user approves the device.
    pub verification_uri: String,
    /// The same page with the code prefilled, when the provider offers it.
    pub verification_uri_complete: Option<String>,
    /// How long the code is valid, in seconds (clamped to at most 86400).
    pub expires_in: u64,
    /// Unix seconds at which the server stops accepting the code.
    pub expires_at: i64,
    /// Polling interval the server asked for, in seconds (clamped to 1..=3600).
    pub interval: u64,
    device_code: SecretString,
    resource: Option<String>,
}

impl fmt::Debug for DeviceAuthorization {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceAuthorization")
            .field("user_code", &self.user_code)
            .field("verification_uri", &self.verification_uri)
            .field("verification_uri_complete", &self.verification_uri_complete)
            .field("expires_in", &self.expires_in)
            .field("expires_at", &self.expires_at)
            .field("interval", &self.interval)
            .finish_non_exhaustive()
    }
}

/// Starts the device flow; `OIDC_004` when the provider advertises no endpoint.
pub(crate) async fn request_device_code(
    provider: &Provider,
    endpoints: &ProviderEndpoints,
    scopes: &[&str],
    resource: Option<&str>,
) -> Result<DeviceAuthorization> {
    let endpoint = provider
        .metadata
        .device_authorization_endpoint
        .as_deref()
        .ok_or_else(|| {
            AuthAiError::new(ErrorCode::Oidc004)
                .with_message("The provider advertises no device_authorization_endpoint")
        })?;

    let scope = scopes.join(" ");
    let mut form: Vec<(&str, &str)> = vec![("scope", &scope)];
    if let Some(resource) = resource {
        form.push(("resource", resource));
    }
    let response = endpoints.post(endpoint, &form).await.map_err(|_| {
        AuthAiError::new(ErrorCode::Oidc005).with_message("The device authorization request failed")
    })?;
    if !response.is_success() {
        return Err(device_refusal(&response));
    }
    let parsed: DeviceAuthorizationResponse = response.parse_json().map_err(|err| {
        AuthAiError::new(ErrorCode::Oidc005)
            .with_message("The device authorization response has an unexpected shape")
            .with_source(err)
    })?;
    if parsed.device_code.is_empty()
        || parsed.user_code.is_empty()
        || parsed.verification_uri.is_empty()
    {
        return Err(AuthAiError::new(ErrorCode::Oidc005)
            .with_message("The device authorization response has empty required fields"));
    }
    if parsed.expires_in <= 0 {
        return Err(AuthAiError::new(ErrorCode::Oidc005)
            .with_message("The device authorization response has no valid lifetime"));
    }
    let expires_in = u64::try_from(parsed.expires_in)
        .map_err(|_| {
            AuthAiError::new(ErrorCode::Oidc005)
                .with_message("Invalid device authorization lifetime")
        })?
        .min(MAX_EXPIRES_IN_SECONDS);
    Ok(DeviceAuthorization {
        user_code: parsed.user_code,
        verification_uri: parsed.verification_uri,
        verification_uri_complete: parsed.verification_uri_complete,
        expires_in,
        expires_at: (now_unix_f64() + expires_in as f64) as i64,
        interval: parsed
            .interval
            .unwrap_or(DEFAULT_INTERVAL_SECONDS)
            .clamp(1, MAX_INTERVAL_SECONDS),
        device_code: SecretString::new(parsed.device_code),
        resource: resource.map(ToOwned::to_owned),
    })
}

/// Polls until approval, denial or expiry. Dropping the future cancels the wait.
pub(crate) async fn poll_device_token(
    provider: &Provider,
    endpoints: &ProviderEndpoints,
    authorization: &DeviceAuthorization,
) -> Result<TokenSet> {
    // The field is public; clamp again in case a caller constructed one by hand.
    let mut interval = authorization.interval.clamp(1, MAX_INTERVAL_SECONDS);
    loop {
        let remaining = authorization
            .expires_at
            .saturating_sub(now_unix_f64() as i64);
        if remaining <= 0 {
            return Err(
                AuthAiError::new(ErrorCode::Oidc005).with_message("Device authorization expired")
            );
        }
        tokio::time::sleep(Duration::from_secs(
            interval.min(u64::try_from(remaining).unwrap_or(u64::MAX)),
        ))
        .await;
        if now_unix_f64() as i64 >= authorization.expires_at {
            return Err(
                AuthAiError::new(ErrorCode::Oidc005).with_message("Device authorization expired")
            );
        }
        let mut form: Vec<(&str, &str)> = vec![
            ("grant_type", DEVICE_GRANT_TYPE),
            ("device_code", authorization.device_code.expose_secret()),
        ];
        if let Some(resource) = authorization.resource.as_deref() {
            form.push(("resource", resource));
        }
        let response = endpoints
            .post(&provider.metadata.token_endpoint, &form)
            .await
            .map_err(|_| {
                // The transport error carries the request, device_code included.
                AuthAiError::new(ErrorCode::Oidc005).with_message("The device token request failed")
            })?;
        if response.is_success() {
            let token: TokenResponse = response.parse_json().map_err(|_| {
                AuthAiError::new(ErrorCode::Oidc005)
                    .with_message("The token response has an unexpected shape")
            })?;
            return to_token_set(token).map_err(|_| {
                AuthAiError::new(ErrorCode::Oidc005)
                    .with_message("The token response has an unexpected shape")
            });
        }
        let error = response
            .parse_json::<ErrorResponse>()
            .ok()
            .and_then(|body| body.error);
        match error.as_deref() {
            Some("authorization_pending") => {}
            Some("slow_down") => {
                interval = interval
                    .saturating_add(SLOW_DOWN_ADDITION_SECONDS)
                    .min(MAX_INTERVAL_SECONDS);
            }
            Some("access_denied" | "expired_token") => {
                return Err(device_refusal_with(&response, error.as_deref()));
            }
            _ => return Err(device_refusal_with(&response, error.as_deref())),
        }
    }
}

fn device_refusal(response: &crate::transport::HttpResponse) -> AuthAiError {
    device_refusal_with(response, None)
}

fn device_refusal_with(
    response: &crate::transport::HttpResponse,
    error: Option<&str>,
) -> AuthAiError {
    let mut refusal = match error {
        Some(error) => AuthAiError::new(ErrorCode::Oidc005)
            .with_message(format!("Device authorization rejected: {error}"))
            .with_detail("oauthError", error),
        None => {
            AuthAiError::new(ErrorCode::Oidc005).with_message("Device authorization was refused")
        }
    };
    refusal = refusal.with_detail("status", i64::from(response.status));
    refusal
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_never_carries_the_device_code() {
        let authorization = DeviceAuthorization {
            user_code: "ABCD-EFGH".to_owned(),
            verification_uri: "https://idp.test/device".to_owned(),
            verification_uri_complete: None,
            expires_in: 600,
            expires_at: 1_800_000_000,
            interval: 5,
            device_code: SecretString::new("device-secret-123"),
            resource: None,
        };
        let rendered = format!("{authorization:?}");
        assert!(!rendered.contains("device-secret-123"));
        assert!(rendered.contains("ABCD-EFGH"));
    }
}
