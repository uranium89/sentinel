//! `ScopeGuard`: the single gate every outbound request must pass.
//!
//! Responsibilities (safety invariants INV-1 to INV-3, INV-10):
//! - scheme, host, and path allowlisting,
//! - DNS resolution and SSRF blocklisting,
//! - token-bucket rate limiting, concurrency caps, and request budgets,
//! - HTTP method policy.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use reqwest::Method;
use sentinel_core::{ScopePolicy, SentinelError};
use tokio::sync::{Mutex, Semaphore};
use url::{Host, Url};

use crate::ip_guard::is_blocked_ip;

/// Default per-host rate limit when no policy value is supplied.
pub const DEFAULT_RATE_LIMIT_RPS: f64 = 5.0;

/// A URL that passed every scope check, with its validated addresses.
#[derive(Debug, Clone)]
pub struct ValidatedTarget {
    /// The checked URL.
    pub url: Url,
    /// Resolved addresses, all of which passed the blocklist.
    pub resolved_addrs: Vec<SocketAddr>,
}

struct BucketState {
    tokens: f64,
    last_refill: Instant,
}

struct TokenBucket {
    state: Mutex<BucketState>,
    rps: f64,
}

impl TokenBucket {
    fn new(rps: f64) -> Self {
        Self {
            state: Mutex::new(BucketState {
                tokens: rps.max(1.0),
                last_refill: Instant::now(),
            }),
            rps,
        }
    }

    async fn acquire(&self) {
        loop {
            let wait = {
                let mut state = self.state.lock().await;
                let now = Instant::now();
                let elapsed = now.duration_since(state.last_refill).as_secs_f64();
                state.tokens = (state.tokens + elapsed * self.rps).min(self.rps.max(1.0));
                state.last_refill = now;
                if state.tokens >= 1.0 {
                    state.tokens -= 1.0;
                    None
                } else {
                    Some(Duration::from_secs_f64((1.0 - state.tokens) / self.rps))
                }
            };
            match wait {
                None => return,
                Some(delay) => tokio::time::sleep(delay).await,
            }
        }
    }
}

/// Validate every resolved address against the SSRF blocklist.
///
/// All addresses are checked, not just the first: this is what defeats DNS
/// rebinding where one answer is public and a later one is private.
///
/// # Errors
///
/// Returns [`SentinelError::SsrfBlocked`] when any address is blocked.
/// Loopback is tolerated only when `allow_loopback` is set (isolated local
/// benchmarks).
pub fn validate_resolved_addrs(
    allow_loopback: bool,
    host: &str,
    addrs: &[SocketAddr],
) -> Result<(), SentinelError> {
    for addr in addrs {
        let loopback_override = allow_loopback && addr.ip().is_loopback();
        if is_blocked_ip(addr.ip()) && !loopback_override {
            let ip = addr.ip();
            return Err(SentinelError::SsrfBlocked {
                message: format!("{host} resolved to blocked address {ip}"),
            });
        }
    }
    Ok(())
}

/// Enforces a [`ScopePolicy`] on every request.
pub struct ScopeGuard {
    policy: ScopePolicy,
    rate: TokenBucket,
    slots: Semaphore,
    remaining_budget: AtomicU64,
}

impl std::fmt::Debug for ScopeGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScopeGuard")
            .field("policy", &self.policy)
            .field("remaining_budget", &self.remaining_budget())
            .finish_non_exhaustive()
    }
}

impl ScopeGuard {
    /// Build a guard from a validated policy.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::InvalidInput`] when the policy is invalid.
    pub fn new(policy: ScopePolicy) -> Result<Self, SentinelError> {
        policy.validate()?;
        let slots = Semaphore::new(policy.max_concurrency);
        let remaining_budget = AtomicU64::new(policy.request_budget);
        let rate = TokenBucket::new(policy.rate_limit_rps);
        Ok(Self {
            policy,
            rate,
            slots,
            remaining_budget,
        })
    }

    /// The enforced policy.
    #[must_use]
    pub fn policy(&self) -> &ScopePolicy {
        &self.policy
    }

    /// Requests left in the session budget.
    #[must_use]
    pub fn remaining_budget(&self) -> u64 {
        self.remaining_budget.load(Ordering::SeqCst)
    }

    /// Wait for a concurrency slot. The permit is released on drop.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::Internal`] if the semaphore was closed.
    pub async fn acquire_slot(&self) -> Result<tokio::sync::SemaphorePermit<'_>, SentinelError> {
        self.slots
            .acquire()
            .await
            .map_err(|_| SentinelError::Internal {
                message: "scope semaphore closed".to_owned(),
            })
    }

    /// Consume one request from the budget and wait for rate-limit capacity.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::BudgetExhausted`] when no requests remain.
    pub async fn acquire_request(&self) -> Result<(), SentinelError> {
        let mut current = self.remaining_budget.load(Ordering::SeqCst);
        loop {
            if current == 0 {
                return Err(SentinelError::BudgetExhausted);
            }
            match self.remaining_budget.compare_exchange(
                current,
                current - 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => break,
                Err(actual) => current = actual,
            }
        }
        self.rate.acquire().await;
        Ok(())
    }

    /// Validate scheme, method, host, path, and resolved addresses.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::ScopeViolation`] for out-of-scope
    /// scheme/method/host/path, [`SentinelError::SsrfBlocked`] when any
    /// resolved address is blocked, or [`SentinelError::NetworkError`] when
    /// resolution fails or returns nothing.
    pub async fn check_url(
        &self,
        url: &Url,
        method: &Method,
    ) -> Result<ValidatedTarget, SentinelError> {
        self.check_method(method)?;
        Self::check_scheme(url)?;
        self.check_host(url)?;
        self.check_path(url)?;

        let port = url
            .port_or_known_default()
            .ok_or_else(|| SentinelError::ScopeViolation {
                message: format!("URL has no usable port: {url}"),
            })?;

        let addrs: Vec<SocketAddr> = match url.host() {
            Some(Host::Domain(domain)) => tokio::net::lookup_host((domain, port))
                .await
                .map_err(|error| SentinelError::NetworkError {
                    message: format!("DNS resolution failed for {domain}: {error}"),
                })?
                .collect(),
            Some(Host::Ipv4(ip)) => vec![SocketAddr::new(ip.into(), port)],
            Some(Host::Ipv6(ip)) => vec![SocketAddr::new(ip.into(), port)],
            None => {
                return Err(SentinelError::ScopeViolation {
                    message: format!("URL has no host: {url}"),
                });
            }
        };

        if addrs.is_empty() {
            return Err(SentinelError::NetworkError {
                message: format!("DNS returned no addresses for {url}"),
            });
        }

        validate_resolved_addrs(
            self.policy.allow_loopback_for_local_benchmark,
            url.host_str().unwrap_or("?"),
            &addrs,
        )?;

        Ok(ValidatedTarget {
            url: url.clone(),
            resolved_addrs: addrs,
        })
    }

    fn check_method(&self, method: &Method) -> Result<(), SentinelError> {
        match *method {
            Method::GET | Method::HEAD | Method::OPTIONS => Ok(()),
            Method::POST | Method::PUT | Method::PATCH => {
                if self.policy.allow_destructive_methods {
                    Ok(())
                } else {
                    Err(SentinelError::ScopeViolation {
                        message: format!("method {method} requires allow_destructive_methods"),
                    })
                }
            }
            _ => Err(SentinelError::ScopeViolation {
                message: format!("method {method} is never allowed"),
            }),
        }
    }

    fn check_scheme(url: &Url) -> Result<(), SentinelError> {
        match url.scheme() {
            "http" | "https" => Ok(()),
            other => Err(SentinelError::ScopeViolation {
                message: format!("scheme {other:?} is not allowed; use http or https"),
            }),
        }
    }

    fn check_host(&self, url: &Url) -> Result<(), SentinelError> {
        let host = match url.host() {
            Some(Host::Domain(domain)) => domain.to_owned(),
            Some(Host::Ipv4(ip)) => ip.to_string(),
            Some(Host::Ipv6(ip)) => ip.to_string(),
            None => String::new(),
        };
        if host.is_empty() || !self.policy.host_allowed(&host) {
            return Err(SentinelError::ScopeViolation {
                message: format!("host {host:?} is not in the attested scope"),
            });
        }
        Ok(())
    }

    fn check_path(&self, url: &Url) -> Result<(), SentinelError> {
        let path = url.path();
        if let Some(excluded) = self
            .policy
            .excluded_paths
            .iter()
            .find(|excluded| path.starts_with(excluded.as_str()))
        {
            return Err(SentinelError::ScopeViolation {
                message: format!("path {path:?} is excluded ({excluded:?})"),
            });
        }
        if !self.policy.allowed_paths.is_empty()
            && !self
                .policy
                .allowed_paths
                .iter()
                .any(|allowed| path.starts_with(allowed.as_str()))
        {
            return Err(SentinelError::ScopeViolation {
                message: format!("path {path:?} is not in the allowed paths"),
            });
        }
        Ok(())
    }
}
