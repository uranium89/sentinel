//! `browser_session`: headless Chromium session with CDP request
//! interception bound to [`ScopeGuard`].
//!
//! Every subrequest the page initiates (scripts, XHR, images, redirects) is
//! paused by the Fetch domain and either continued or failed based on the
//! scope guard. The browser runs with an isolated temporary profile, and
//! screenshots are written only inside the session artifact directory.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use chromiumoxide::browser::{Browser, BrowserConfig};
use chromiumoxide::cdp::browser_protocol::fetch::{
    ContinueRequestParams, EnableParams, EventRequestPaused, FailRequestParams,
};
use chromiumoxide::cdp::browser_protocol::network::ErrorReason;
use chromiumoxide::page::ScreenshotParams;
use futures::StreamExt;
use schemars::JsonSchema;
use scraper::{Html, Selector};
use sentinel_core::{SentinelError, UntrustedContent};
use sentinel_scope::{Method, ScopeGuard};
use sentinel_store::AuditEntry;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use url::Url;

/// Cap on extracted page text.
pub const MAX_DOM_TEXT: usize = 20_000;
/// Cap on recorded requests.
pub const MAX_RECORDED_REQUESTS: usize = 500;

/// Input for the `browser_session` tool.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
pub struct BrowserSessionParams {
    /// `navigate`, `extract_dom`, `screenshot`, `list_requests`, or `close`.
    pub action: String,
    /// Target URL for `navigate`.
    pub url: Option<String>,
    /// CSS selector for `extract_dom`.
    pub selector: Option<String>,
}

/// One request observed by the interceptor.
#[derive(Debug, Clone, Serialize)]
pub struct RecordedRequest {
    /// Requested URL (sanitized).
    pub url: String,
    /// HTTP method.
    pub method: String,
    /// Whether the scope guard allowed it.
    pub allowed: bool,
    /// Why it was blocked.
    pub reason: Option<String>,
}

/// A form discovered in the rendered DOM.
#[derive(Debug, Clone, Serialize)]
pub struct FormSummary {
    /// Resolved action URL.
    pub action: String,
    /// Form method.
    pub method: String,
}

/// Result of one browser action.
#[derive(Debug, Clone, Serialize)]
pub struct BrowserActionOutput {
    /// Action that ran.
    pub action: String,
    /// Current page URL.
    pub url: Option<String>,
    /// Page title (untrusted).
    pub title: Option<UntrustedContent>,
    /// Rendered text (untrusted).
    pub text: Option<UntrustedContent>,
    /// Links discovered in the rendered DOM.
    pub links: Vec<String>,
    /// Forms discovered in the rendered DOM.
    pub forms: Vec<FormSummary>,
    /// Mixed-content warnings (HTTP subrequests on an HTTPS page).
    pub mixed_content: Vec<String>,
    /// Recorded requests (for `list_requests`).
    pub requests: Vec<RecordedRequest>,
    /// Saved screenshot path.
    pub screenshot_path: Option<String>,
    /// Whether the browser was closed.
    pub closed: bool,
}

/// Parsed rendered-DOM summary.
#[derive(Debug, Clone, Serialize)]
pub struct DomSummary {
    /// Page title.
    pub title: Option<String>,
    /// Collapsed visible text (capped).
    pub text: String,
    /// Resolved links.
    pub links: Vec<String>,
    /// Discovered forms.
    pub forms: Vec<FormSummary>,
}

/// A running headless browser bound to one page.
pub struct BrowserSession {
    browser: Browser,
    page: chromiumoxide::page::Page,
    tasks: Vec<JoinHandle<()>>,
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
    audit: Arc<Mutex<Vec<AuditEntry>>>,
    user_data_dir: PathBuf,
    artifacts_dir: PathBuf,
}

impl std::fmt::Debug for BrowserSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrowserSession")
            .field("user_data_dir", &self.user_data_dir)
            .field("artifacts_dir", &self.artifacts_dir)
            .finish_non_exhaustive()
    }
}

/// Locate a Chromium binary: `SENTINEL_CHROMIUM` first, then `PATH`.
#[must_use]
pub fn chromium_binary() -> Option<PathBuf> {
    if let Some(explicit) = std::env::var_os("SENTINEL_CHROMIUM") {
        let path = PathBuf::from(explicit);
        if path.is_file() {
            return Some(path);
        }
    }
    let path = std::env::var_os("PATH").map_or_else(PathBuf::new, PathBuf::from);
    [
        "chromium",
        "chromium-browser",
        "google-chrome",
        "google-chrome-stable",
        "chrome",
    ]
    .iter()
    .find_map(|name| {
        std::env::split_paths(&path)
            .map(|directory| directory.join(name))
            .find(|candidate| candidate.is_file())
    })
}

impl BrowserSession {
    /// Launch headless Chromium and install the scope interceptor.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::BrowserUnavailable`] when no browser binary is
    /// found or the launch fails, and [`SentinelError::Internal`] for CDP
    /// setup failures.
    pub async fn launch(
        guard: Arc<ScopeGuard>,
        session_id: &str,
        artifacts_dir: PathBuf,
    ) -> Result<Self, SentinelError> {
        let binary = chromium_binary().ok_or_else(|| SentinelError::BrowserUnavailable {
            message: "no Chromium/Chrome binary found; install one or set SENTINEL_CHROMIUM"
                .to_owned(),
        })?;
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        let user_data_dir =
            std::env::temp_dir().join(format!("sentinel-chromium-{}-{unique}", std::process::id()));
        std::fs::create_dir_all(&user_data_dir).map_err(|error| {
            SentinelError::BrowserUnavailable {
                message: format!("cannot create browser profile directory: {error}"),
            }
        })?;
        std::fs::create_dir_all(&artifacts_dir).map_err(|error| SentinelError::Internal {
            message: format!("cannot create artifact directory: {error}"),
        })?;

        let mut builder = BrowserConfig::builder()
            .chrome_executable(&binary)
            .user_data_dir(&user_data_dir)
            .arg("--disable-extensions")
            .arg("--disable-background-networking")
            .arg("--disable-sync")
            .arg("--no-first-run")
            .arg("--disable-file-system")
            .arg("--disable-default-apps");
        if std::env::var("SENTINEL_CHROMIUM_NO_SANDBOX").is_ok_and(|value| value == "1") {
            builder = builder.no_sandbox();
        }
        let config = builder
            .build()
            .map_err(|error| SentinelError::BrowserUnavailable {
                message: format!("invalid browser configuration: {error}"),
            })?;

        let (browser, mut handler) =
            Browser::launch(config)
                .await
                .map_err(|error| SentinelError::BrowserUnavailable {
                    message: format!("failed to launch Chromium: {error}"),
                })?;
        let handler_task = tokio::spawn(async move { while handler.next().await.is_some() {} });
        let page =
            browser
                .new_page("about:blank")
                .await
                .map_err(|error| SentinelError::Internal {
                    message: format!("failed to open browser page: {error}"),
                })?;

        let requests: Arc<Mutex<Vec<RecordedRequest>>> = Arc::new(Mutex::new(Vec::new()));
        let audit: Arc<Mutex<Vec<AuditEntry>>> = Arc::new(Mutex::new(Vec::new()));
        let interceptor = spawn_interceptor(
            page.clone(),
            guard,
            session_id.to_owned(),
            requests.clone(),
            audit.clone(),
        )
        .await?;

        Ok(Self {
            browser,
            page,
            tasks: vec![handler_task, interceptor],
            requests,
            audit,
            user_data_dir,
            artifacts_dir,
        })
    }

    /// Navigate to `url` and summarize the rendered page.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError`] for invalid URLs or CDP failures.
    pub async fn navigate(&mut self, url: &str) -> Result<BrowserActionOutput, SentinelError> {
        let parsed = Url::parse(url)
            .map_err(|error| SentinelError::invalid_input(format!("invalid URL: {error}")))?;
        self.page
            .goto(parsed.as_str())
            .await
            .map_err(|error| SentinelError::NetworkError {
                message: format!("browser navigation failed: {error}"),
            })?;
        let content = self.content().await?;
        let page_url = self.current_url().await?;
        let dom = summarize_dom(&content, &page_url, None);
        let mixed_content = self.mixed_content(&page_url).await;
        Ok(BrowserActionOutput {
            action: "navigate".to_owned(),
            url: Some(page_url),
            title: dom.title.map(|title| untrusted("title", title)),
            text: Some(untrusted("rendered-text", dom.text)),
            links: dom.links,
            forms: dom.forms,
            mixed_content,
            requests: Vec::new(),
            screenshot_path: None,
            closed: false,
        })
    }

    /// Extract the rendered DOM text (optionally under a selector).
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError`] for an invalid selector or CDP failure.
    pub async fn extract_dom(
        &mut self,
        selector: Option<&str>,
    ) -> Result<BrowserActionOutput, SentinelError> {
        if let Some(selector) = selector {
            Selector::parse(selector).map_err(|error| {
                SentinelError::invalid_input(format!("invalid selector {selector:?}: {error:?}"))
            })?;
        }
        let content = self.content().await?;
        let page_url = self.current_url().await?;
        let dom = summarize_dom(&content, &page_url, selector);
        Ok(BrowserActionOutput {
            action: "extract_dom".to_owned(),
            url: Some(page_url),
            title: dom.title.map(|title| untrusted("title", title)),
            text: Some(untrusted("rendered-text", dom.text)),
            links: dom.links,
            forms: dom.forms,
            mixed_content: Vec::new(),
            requests: Vec::new(),
            screenshot_path: None,
            closed: false,
        })
    }

    /// Capture a PNG screenshot inside the session artifact directory.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError`] on CDP or filesystem failure.
    pub async fn screenshot(&mut self) -> Result<BrowserActionOutput, SentinelError> {
        let bytes = self
            .page
            .screenshot(ScreenshotParams::builder().full_page(true).build())
            .await
            .map_err(|error| SentinelError::Internal {
                message: format!("screenshot failed: {error}"),
            })?;
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        let path = self.artifacts_dir.join(format!("screenshot-{unique}.png"));
        std::fs::write(&path, bytes).map_err(|error| SentinelError::Internal {
            message: format!("failed to save screenshot: {error}"),
        })?;
        Ok(BrowserActionOutput {
            action: "screenshot".to_owned(),
            url: Some(self.current_url().await?),
            title: None,
            text: None,
            links: Vec::new(),
            forms: Vec::new(),
            mixed_content: Vec::new(),
            requests: Vec::new(),
            screenshot_path: Some(path.display().to_string()),
            closed: false,
        })
    }

    /// Snapshot of every intercepted request so far.
    pub async fn list_requests(&self) -> BrowserActionOutput {
        BrowserActionOutput {
            action: "list_requests".to_owned(),
            url: None,
            title: None,
            text: None,
            links: Vec::new(),
            forms: Vec::new(),
            mixed_content: Vec::new(),
            requests: self.requests.lock().await.clone(),
            screenshot_path: None,
            closed: false,
        }
    }

    /// Drain audit entries produced by the interceptor.
    pub async fn take_audit(&self) -> Vec<AuditEntry> {
        std::mem::take(&mut *self.audit.lock().await)
    }

    /// Close the browser and delete the temporary profile.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError`] if the browser fails to close cleanly.
    pub async fn close(mut self) -> Result<(), SentinelError> {
        for task in self.tasks.drain(..) {
            task.abort();
        }
        self.browser
            .close()
            .await
            .map_err(|error| SentinelError::Internal {
                message: format!("failed to close browser: {error}"),
            })?;
        let _ = std::fs::remove_dir_all(&self.user_data_dir);
        Ok(())
    }

    async fn content(&self) -> Result<String, SentinelError> {
        self.page
            .content()
            .await
            .map_err(|error| SentinelError::Internal {
                message: format!("failed to read page content: {error}"),
            })
    }

    async fn current_url(&self) -> Result<String, SentinelError> {
        self.page
            .url()
            .await
            .map_err(|error| SentinelError::Internal {
                message: format!("failed to read page URL: {error}"),
            })
            .map(Option::unwrap_or_default)
    }

    async fn mixed_content(&self, page_url: &str) -> Vec<String> {
        if !page_url.starts_with("https://") {
            return Vec::new();
        }
        self.requests
            .lock()
            .await
            .iter()
            .filter(|request| request.url.starts_with("http://"))
            .map(|request| format!("mixed content: {} over HTTPS", request.url))
            .take(50)
            .collect()
    }
}

/// Pure interception decision: parse and check one browser request.
///
/// # Errors
///
/// Returns [`SentinelError`] for invalid URLs/methods or scope violations.
pub async fn decide_request(
    guard: &ScopeGuard,
    url: &str,
    method: &str,
) -> Result<(), SentinelError> {
    let parsed = Url::parse(url)
        .map_err(|error| SentinelError::invalid_input(format!("invalid URL: {error}")))?;
    let method = Method::from_bytes(method.to_ascii_uppercase().as_bytes())
        .map_err(|error| SentinelError::invalid_input(format!("invalid method: {error}")))?;
    guard.check_url(&parsed, &method).await?;
    Ok(())
}

async fn spawn_interceptor(
    page: chromiumoxide::page::Page,
    guard: Arc<ScopeGuard>,
    session_id: String,
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
    audit: Arc<Mutex<Vec<AuditEntry>>>,
) -> Result<JoinHandle<()>, SentinelError> {
    let mut paused = page
        .event_listener::<EventRequestPaused>()
        .await
        .map_err(|error| SentinelError::Internal {
            message: format!("failed to subscribe to request events: {error}"),
        })?;
    page.execute(EnableParams::builder().build())
        .await
        .map_err(|error| SentinelError::Internal {
            message: format!("failed to enable request interception: {error}"),
        })?;
    Ok(tokio::spawn(async move {
        while let Some(event) = paused.next().await {
            handle_paused_request(&page, &guard, &session_id, &requests, &audit, event).await;
        }
    }))
}

async fn handle_paused_request(
    page: &chromiumoxide::page::Page,
    guard: &ScopeGuard,
    session_id: &str,
    requests: &Mutex<Vec<RecordedRequest>>,
    audit: &Mutex<Vec<AuditEntry>>,
    event: Arc<EventRequestPaused>,
) {
    let raw_url = event.request.url.clone();
    let raw_method = event.request.method.clone();
    let decision = decide_request(guard, &raw_url, &raw_method).await;
    let method = Method::from_bytes(raw_method.to_ascii_uppercase().as_bytes())
        .map_or_else(|_| "GET".to_owned(), |method| method.to_string());
    match decision {
        Ok(()) => {
            let _ = page
                .execute(ContinueRequestParams::new(event.request_id.clone()))
                .await;
            record(
                requests,
                audit,
                session_id,
                RecordedRequest {
                    url: raw_url,
                    method,
                    allowed: true,
                    reason: None,
                },
            )
            .await;
        }
        Err(error) => {
            let reason = error.to_string();
            let _ = page
                .execute(FailRequestParams::new(
                    event.request_id.clone(),
                    ErrorReason::BlockedByClient,
                ))
                .await;
            record(
                requests,
                audit,
                session_id,
                RecordedRequest {
                    url: raw_url,
                    method,
                    allowed: false,
                    reason: Some(reason),
                },
            )
            .await;
        }
    }
}

async fn record(
    requests: &Mutex<Vec<RecordedRequest>>,
    audit: &Mutex<Vec<AuditEntry>>,
    session_id: &str,
    request: RecordedRequest,
) {
    let entry = if request.allowed {
        AuditEntry::allowed(session_id, "browser_session", &request.method, &request.url)
    } else {
        AuditEntry::blocked(
            session_id,
            "browser_session",
            &request.method,
            &request.url,
            request.reason.clone().unwrap_or_default(),
        )
    };
    {
        let mut requests_guard = requests.lock().await;
        if requests_guard.len() < MAX_RECORDED_REQUESTS {
            requests_guard.push(request);
        }
    }
    audit.lock().await.push(entry);
}

fn untrusted(content_type: &str, body: String) -> UntrustedContent {
    let mut content = UntrustedContent::new("browser", content_type, body);
    content.sanitize_control_chars();
    content
}

/// Summarize rendered HTML into text, links, and forms.
#[must_use]
pub fn summarize_dom(html: &str, page_url: &str, selector: Option<&str>) -> DomSummary {
    let document = Html::parse_document(html);
    let title = Selector::parse("title")
        .ok()
        .and_then(|selector| {
            document
                .select(&selector)
                .next()
                .map(|element| element.text().collect::<String>().trim().to_owned())
        })
        .filter(|title| !title.is_empty());

    let text = match selector.and_then(|selector| Selector::parse(selector).ok()) {
        Some(selector) => document
            .select(&selector)
            .flat_map(|element| element.text())
            .collect::<Vec<_>>()
            .join(" "),
        None => document.root_element().text().collect::<Vec<_>>().join(" "),
    };
    let text: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let text: String = text.chars().take(MAX_DOM_TEXT).collect();

    let base = Url::parse(page_url).ok();
    let resolve = |raw: &str| -> Option<String> {
        match &base {
            Some(base) => base.join(raw).ok().map(|url| url.to_string()),
            None => None,
        }
    };
    let mut links: Vec<String> = Vec::new();
    if let Ok(selector) = Selector::parse("a[href]") {
        for element in document.select(&selector) {
            if let Some(href) = element.value().attr("href") {
                if let Some(resolved) = resolve(href) {
                    if !links.contains(&resolved) {
                        links.push(resolved);
                    }
                }
            }
        }
    }
    let mut forms = Vec::new();
    if let Ok(selector) = Selector::parse("form") {
        for element in document.select(&selector) {
            let action = element.value().attr("action").unwrap_or("");
            let method = element
                .value()
                .attr("method")
                .unwrap_or("get")
                .to_ascii_lowercase();
            forms.push(FormSummary {
                action: resolve(action).unwrap_or_else(|| action.to_owned()),
                method,
            });
        }
    }
    DomSummary {
        title,
        text,
        links,
        forms,
    }
}

/// Default artifact directory under a session root.
#[must_use]
pub fn artifacts_dir(session_root: &Path) -> PathBuf {
    session_root.join("artifacts")
}
