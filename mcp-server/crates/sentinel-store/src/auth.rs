//! Memory-only credential storage.
//!
//! Auth headers and cookies live exclusively in RAM, are zeroized on drop,
//! and are never serialized to disk (safety invariant INV-5). There is
//! intentionally no persistence API.

use std::collections::HashMap;
use std::fmt;

use zeroize::Zeroizing;

/// One named auth profile (`anon`, `user`, `admin`, ...).
#[derive(Default)]
pub struct AuthProfile {
    headers: HashMap<String, Zeroizing<String>>,
    cookies: HashMap<String, Zeroizing<String>>,
}

impl fmt::Debug for AuthProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthProfile")
            .field(
                "headers",
                &format_args!("<{} redacted>", self.headers.len()),
            )
            .field(
                "cookies",
                &format_args!("<{} redacted>", self.cookies.len()),
            )
            .finish()
    }
}

impl AuthProfile {
    /// Header value for `name`, if set.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(|value| value.as_str())
    }

    /// Cookie value for `name`, if set.
    #[must_use]
    pub fn cookie(&self, name: &str) -> Option<&str> {
        self.cookies.get(name).map(|value| value.as_str())
    }

    /// All header names in this profile.
    pub fn header_names(&self) -> impl Iterator<Item = &str> {
        self.headers.keys().map(String::as_str)
    }

    /// All cookie names in this profile.
    pub fn cookie_names(&self) -> impl Iterator<Item = &str> {
        self.cookies.keys().map(String::as_str)
    }
}

/// Ephemeral, in-memory auth store keyed by profile name.
#[derive(Debug, Default)]
pub struct MemoryAuthStore {
    profiles: HashMap<String, AuthProfile>,
}

impl MemoryAuthStore {
    /// Create an empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Set a header on a profile, creating the profile if needed.
    pub fn set_header(&mut self, profile: &str, name: &str, value: impl Into<String>) {
        self.profiles
            .entry(profile.to_owned())
            .or_default()
            .headers
            .insert(name.to_owned(), Zeroizing::new(value.into()));
    }

    /// Set a cookie on a profile, creating the profile if needed.
    pub fn set_cookie(&mut self, profile: &str, name: &str, value: impl Into<String>) {
        self.profiles
            .entry(profile.to_owned())
            .or_default()
            .cookies
            .insert(name.to_owned(), Zeroizing::new(value.into()));
    }

    /// Read a profile.
    #[must_use]
    pub fn profile(&self, profile: &str) -> Option<&AuthProfile> {
        self.profiles.get(profile)
    }

    /// Remove a profile (its secrets are zeroized when dropped).
    pub fn remove_profile(&mut self, profile: &str) -> bool {
        self.profiles.remove(profile).is_some()
    }

    /// Profile names currently held in memory.
    pub fn profile_names(&self) -> impl Iterator<Item = &str> {
        self.profiles.keys().map(String::as_str)
    }
}
