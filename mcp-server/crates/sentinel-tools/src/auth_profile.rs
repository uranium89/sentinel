//! Auth-profile tools: session-memory credentials only.
//!
//! Values are stored exclusively in [`MemoryAuthStore`] (`Zeroizing<String>`)
//! and are never returned, logged, or persisted (INV-5).

use std::collections::BTreeMap;

use schemars::JsonSchema;
use sentinel_core::SentinelError;
use sentinel_store::MemoryAuthStore;
use serde::{Deserialize, Serialize};

/// Input for `auth_profile_set`.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
pub struct AuthProfileSetParams {
    /// Profile name (`anon`, `user`, `admin`, ...).
    pub profile: String,
    /// Header name -> value.
    pub headers: BTreeMap<String, String>,
    /// Cookie name -> value.
    pub cookies: Option<BTreeMap<String, String>>,
}

/// Non-secret summary of a stored profile.
#[derive(Debug, Clone, Serialize)]
pub struct AuthProfileSummary {
    /// Profile name.
    pub profile: String,
    /// Header names stored (no values).
    pub header_names: Vec<String>,
    /// Cookie names stored (no values).
    pub cookie_names: Vec<String>,
}

/// Input for `auth_profile_clear`.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
pub struct AuthProfileClearParams {
    /// Profile to remove.
    pub profile: String,
}

/// Result of clearing a profile.
#[derive(Debug, Clone, Serialize)]
pub struct AuthProfileClearOutput {
    /// Profile name.
    pub profile: String,
    /// Whether a profile was removed.
    pub cleared: bool,
}

/// Store credentials in memory and return only their names.
///
/// # Errors
///
/// Returns [`SentinelError::InvalidInput`] for an invalid profile/header/
/// cookie name or an empty value.
pub fn auth_profile_set(
    store: &mut MemoryAuthStore,
    params: AuthProfileSetParams,
) -> Result<AuthProfileSummary, SentinelError> {
    validate_name("profile", &params.profile)?;
    if params.headers.is_empty() && params.cookies.as_ref().map_or(true, BTreeMap::is_empty) {
        return Err(SentinelError::invalid_input(
            "at least one header or cookie is required",
        ));
    }
    for (name, value) in &params.headers {
        validate_token_name("header", name)?;
        if value.is_empty() {
            return Err(SentinelError::invalid_input(format!(
                "header {name:?} has an empty value"
            )));
        }
        store.set_header(&params.profile, name, value);
    }
    for (name, value) in params.cookies.unwrap_or_default() {
        validate_token_name("cookie", &name)?;
        if value.is_empty() {
            return Err(SentinelError::invalid_input(format!(
                "cookie {name:?} has an empty value"
            )));
        }
        store.set_cookie(&params.profile, &name, value);
    }

    let profile = store.profile(&params.profile);
    Ok(AuthProfileSummary {
        profile: params.profile,
        header_names: profile
            .map(|profile| profile.header_names().map(ToOwned::to_owned).collect())
            .unwrap_or_default(),
        cookie_names: profile
            .map(|profile| profile.cookie_names().map(ToOwned::to_owned).collect())
            .unwrap_or_default(),
    })
}

/// Remove a profile from memory.
#[must_use]
pub fn auth_profile_clear(store: &mut MemoryAuthStore, profile: &str) -> AuthProfileClearOutput {
    AuthProfileClearOutput {
        profile: profile.to_owned(),
        cleared: store.remove_profile(profile),
    }
}

fn validate_name(kind: &str, name: &str) -> Result<(), SentinelError> {
    let valid = !name.is_empty()
        && name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-');
    if valid {
        Ok(())
    } else {
        Err(SentinelError::invalid_input(format!(
            "invalid {kind} name {name:?}: expected [A-Za-z0-9_-]+"
        )))
    }
}

fn validate_token_name(kind: &str, name: &str) -> Result<(), SentinelError> {
    let valid = !name.is_empty()
        && name.chars().all(|ch| {
            ch.is_ascii_alphanumeric()
                || matches!(
                    ch,
                    '!' | '#'
                        | '$'
                        | '%'
                        | '&'
                        | '\''
                        | '*'
                        | '+'
                        | '-'
                        | '.'
                        | '^'
                        | '_'
                        | '`'
                        | '|'
                        | '~'
                )
        });
    if valid {
        Ok(())
    } else {
        Err(SentinelError::invalid_input(format!(
            "invalid {kind} name {name:?}"
        )))
    }
}
