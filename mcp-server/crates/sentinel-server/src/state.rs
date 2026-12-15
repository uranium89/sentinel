//! Shared server state.
//!
//! The scoped HTTP client is `None` until `scope_define` succeeds; every
//! network tool fails closed in that case (INV-1).

use std::sync::Arc;

use sentinel_scope::ScopedHttpClient;
use sentinel_store::{MemoryAuthStore, SessionStore};
use sentinel_tools::browser_session::BrowserSession;
use tokio::sync::{Mutex, RwLock};

/// State shared by every MCP tool handler.
#[derive(Clone)]
pub struct AppState {
    /// Active session identifier.
    pub session_id: String,
    /// Scoped HTTP client, initialized by `scope_define`.
    pub http: Arc<RwLock<Option<Arc<ScopedHttpClient>>>>,
    /// Resumable session store.
    pub session: Arc<Mutex<SessionStore>>,
    /// Ephemeral, memory-only credentials.
    pub auth: Arc<Mutex<MemoryAuthStore>>,
    /// Lazily launched headless browser session.
    pub browser: Arc<Mutex<Option<BrowserSession>>>,
}

impl AppState {
    /// Build state around an opened session store.
    #[must_use]
    pub fn new(session: SessionStore) -> Self {
        Self {
            session_id: session.session_id().to_owned(),
            http: Arc::new(RwLock::new(None)),
            session: Arc::new(Mutex::new(session)),
            auth: Arc::new(Mutex::new(MemoryAuthStore::new())),
            browser: Arc::new(Mutex::new(None)),
        }
    }

    /// The active scoped client, if `scope_define` has run.
    pub async fn http_client(&self) -> Option<Arc<ScopedHttpClient>> {
        self.http.read().await.clone()
    }
}
