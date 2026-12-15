//! `crawl_site` tool: bounded, same-scope, robots-aware crawling.
//!
//! Out-of-scope links are filtered through the [`ScopeGuard`] before they are
//! enqueued and are never requested. Pages, depth, and blocked-link records
//! are capped.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};

use schemars::JsonSchema;
use scraper::{Html, Selector};
use sentinel_core::{ScopePolicy, SentinelError, UntrustedContent};
use sentinel_scope::{Method, ScopedHttpClient, ScopedRequest};
use sentinel_store::AuditEntry;
use serde::{Deserialize, Serialize};
use url::Url;

/// Default crawl depth.
pub const DEFAULT_MAX_DEPTH: u8 = 2;
/// Hard cap on crawl depth.
pub const MAX_MAX_DEPTH: u8 = 5;
/// Default page cap.
pub const DEFAULT_MAX_PAGES: usize = 100;
/// Cap on recorded blocked links (the rest are counted but not stored).
pub const MAX_BLOCKED_RECORDS: usize = 200;

/// Input for the `crawl_site` tool.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
pub struct CrawlParams {
    /// Starting URL (must be in scope).
    pub start_url: String,
    /// Maximum link depth (default 2, max 5).
    pub max_depth: Option<u8>,
    /// Maximum pages to fetch (default 100).
    pub max_pages: Option<usize>,
    /// Respect `robots.txt` (default true).
    pub respect_robots: Option<bool>,
    /// Include `sitemap.xml` entries (default true).
    pub include_sitemap: Option<bool>,
}

/// One fetched page.
#[derive(Debug, Serialize)]
pub struct CrawledPage {
    /// Final URL after redirects.
    pub url: String,
    /// HTTP status (0 when the request failed).
    pub status: u16,
    /// HTML title, when present.
    pub title: Option<String>,
    /// Depth at which the page was reached.
    pub depth: u8,
    /// Number of links extracted from the page.
    pub links_found: usize,
}

/// A discovered HTML form.
#[derive(Debug, Serialize)]
pub struct FormInfo {
    /// Resolved action URL.
    pub action: String,
    /// Form method (lowercased, default `get`).
    pub method: String,
    /// Page on which the form was found.
    pub source_page: String,
    /// Whether the action host is on the scope allowlist.
    pub in_scope: bool,
}

/// A host that was seen but never contacted.
#[derive(Debug, Serialize)]
pub struct ExternalHost {
    /// Host name.
    pub host: String,
    /// Number of links to it.
    pub count: usize,
}

/// A link that was refused by the scope guard or robots rules.
#[derive(Debug, Serialize)]
pub struct BlockedLink {
    /// URL that was refused.
    pub url: String,
    /// Why it was refused.
    pub reason: String,
}

/// Result of a crawl.
#[derive(Debug, Serialize)]
pub struct CrawlOutput {
    /// Starting URL.
    pub start_url: String,
    /// Fetched pages.
    pub pages: Vec<CrawledPage>,
    /// Every in-scope URL discovered.
    pub endpoints: Vec<String>,
    /// Discovered forms.
    pub forms: Vec<FormInfo>,
    /// Out-of-scope hosts (never contacted).
    pub external_hosts: Vec<ExternalHost>,
    /// In-scope URLs from `sitemap.xml`.
    pub sitemap_urls: Vec<String>,
    /// Refused links (capped).
    pub blocked: Vec<BlockedLink>,
    /// Whether a cap stopped the crawl early.
    pub truncated: bool,
    /// Audit records to append to the session log.
    #[serde(skip)]
    pub audit: Vec<AuditEntry>,
}

struct CrawlOptions {
    max_depth: u8,
    max_pages: usize,
    respect_robots: bool,
    include_sitemap: bool,
}

impl CrawlOptions {
    fn from_params(params: &CrawlParams) -> Self {
        Self {
            max_depth: params
                .max_depth
                .unwrap_or(DEFAULT_MAX_DEPTH)
                .min(MAX_MAX_DEPTH),
            max_pages: params.max_pages.unwrap_or(DEFAULT_MAX_PAGES).max(1),
            respect_robots: params.respect_robots.unwrap_or(true),
            include_sitemap: params.include_sitemap.unwrap_or(true),
        }
    }
}

#[derive(Debug, Default)]
struct RobotsRules {
    disallowed: Vec<String>,
}

impl RobotsRules {
    fn parse(text: &str) -> Self {
        let mut disallowed = Vec::new();
        let mut applies = false;
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            let value = value.trim();
            match key.trim().to_ascii_lowercase().as_str() {
                "user-agent" => {
                    applies = value == "*" || value.eq_ignore_ascii_case("sentinel");
                }
                "disallow" if applies && !value.is_empty() => {
                    disallowed.push(value.to_owned());
                }
                _ => {}
            }
        }
        Self { disallowed }
    }

    fn allows(&self, path: &str) -> bool {
        !self
            .disallowed
            .iter()
            .any(|rule| path.starts_with(rule.as_str()))
    }
}

struct Crawler<'a> {
    client: &'a ScopedHttpClient,
    session_id: &'a str,
    start: Url,
    options: CrawlOptions,
    robots: RobotsRules,
    queue: VecDeque<(Url, u8)>,
    seen: HashSet<String>,
    pages: Vec<CrawledPage>,
    endpoints: BTreeSet<String>,
    forms: Vec<FormInfo>,
    form_keys: HashSet<String>,
    external: BTreeMap<String, usize>,
    sitemap_urls: Vec<String>,
    blocked: Vec<BlockedLink>,
    audit: Vec<AuditEntry>,
    truncated: bool,
}

/// Crawl a site within the attested scope.
///
/// # Errors
///
/// Returns [`SentinelError`] when the start URL is invalid or out of scope.
pub async fn crawl_site(
    client: &ScopedHttpClient,
    session_id: &str,
    params: CrawlParams,
) -> Result<CrawlOutput, SentinelError> {
    let start = Url::parse(&params.start_url)
        .map_err(|error| SentinelError::invalid_input(format!("invalid URL: {error}")))?;
    let options = CrawlOptions::from_params(&params);
    client.guard().check_url(&start, &Method::GET).await?;

    let robots = if options.respect_robots {
        fetch_robots(client, &start).await
    } else {
        RobotsRules::default()
    };
    let sitemap = if options.include_sitemap {
        fetch_sitemap(client, &start).await
    } else {
        Vec::new()
    };

    let mut crawler = Crawler {
        client,
        session_id,
        start: start.clone(),
        options,
        robots,
        queue: VecDeque::new(),
        seen: HashSet::new(),
        pages: Vec::new(),
        endpoints: BTreeSet::new(),
        forms: Vec::new(),
        form_keys: HashSet::new(),
        external: BTreeMap::new(),
        sitemap_urls: Vec::new(),
        blocked: Vec::new(),
        audit: Vec::new(),
        truncated: false,
    };
    crawler.seen.insert(canonical(&start));
    crawler.endpoints.insert(canonical(&start));
    crawler.queue.push_back((start, 0));
    for url in sitemap {
        crawler.sitemap_urls.push(canonical(&url));
        crawler.enqueue(url, 0).await;
    }
    crawler.run().await;
    Ok(crawler.finish())
}

impl Crawler<'_> {
    async fn run(&mut self) {
        while let Some((url, depth)) = self.queue.pop_front() {
            if self.pages.len() >= self.options.max_pages {
                self.truncated = true;
                break;
            }
            self.crawl_page(url, depth).await;
        }
    }

    async fn crawl_page(&mut self, url: Url, depth: u8) {
        if !self.robots.allows(url.path()) {
            self.record_block(&url, "disallowed by robots.txt".to_owned());
            return;
        }
        let started = std::time::Instant::now();
        let response = match self.client.execute(ScopedRequest::get(url.clone())).await {
            Ok(response) => response,
            Err(error) => {
                self.pages.push(CrawledPage {
                    url: url.to_string(),
                    status: 0,
                    title: None,
                    depth,
                    links_found: 0,
                });
                self.record_block(&url, error.to_string());
                return;
            }
        };
        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let status = response.status.as_u16();
        self.audit.push(
            AuditEntry::allowed(self.session_id, "crawl_site", "GET", url.as_str())
                .with_status(status)
                .with_duration_ms(duration_ms),
        );

        let final_url = response.final_url.clone();
        let parsed = parse_page(&response.body, &final_url, self.client.guard().policy());
        self.pages.push(CrawledPage {
            url: final_url.to_string(),
            status,
            title: parsed.title,
            depth,
            links_found: parsed.links.len(),
        });
        for form in parsed.forms {
            let key = format!("{} {}", form.method, form.action);
            if self.form_keys.insert(key) {
                self.forms.push(form);
            }
        }
        for link in parsed.links {
            self.enqueue(link, depth).await;
        }
    }

    async fn enqueue(&mut self, url: Url, depth: u8) {
        if !matches!(url.scheme(), "http" | "https") {
            return;
        }
        if !self.seen.insert(canonical(&url)) {
            return;
        }
        match self.client.guard().check_url(&url, &Method::GET).await {
            Ok(_) => {
                self.endpoints.insert(canonical(&url));
                if depth < self.options.max_depth {
                    self.queue.push_back((url, depth + 1));
                }
            }
            Err(error) => {
                let host = url.host_str().unwrap_or("?").to_owned();
                *self.external.entry(host).or_insert(0) += 1;
                self.record_block(&url, error.to_string());
            }
        }
    }

    fn record_block(&mut self, url: &Url, reason: String) {
        self.audit.push(AuditEntry::blocked(
            self.session_id,
            "crawl_site",
            "GET",
            url.as_str(),
            reason.clone(),
        ));
        if self.blocked.len() < MAX_BLOCKED_RECORDS {
            self.blocked.push(BlockedLink {
                url: url.to_string(),
                reason,
            });
        } else {
            self.truncated = true;
        }
    }

    fn finish(self) -> CrawlOutput {
        let sitemap_urls = self.sitemap_urls;
        CrawlOutput {
            start_url: self.start.to_string(),
            pages: self.pages,
            endpoints: self.endpoints.into_iter().collect(),
            forms: self.forms,
            external_hosts: self
                .external
                .into_iter()
                .map(|(host, count)| ExternalHost { host, count })
                .collect(),
            sitemap_urls,
            blocked: self.blocked,
            truncated: self.truncated,
            audit: self.audit,
        }
    }
}

struct ParsedPage {
    title: Option<String>,
    links: Vec<Url>,
    forms: Vec<FormInfo>,
}

/// Parse an HTML document. Synchronous by design: scraper's `Html` is
/// `!Send`, so it must never be held across an await in an async fn.
fn parse_page(body: &[u8], page_url: &Url, policy: &ScopePolicy) -> ParsedPage {
    let document = Html::parse_document(&String::from_utf8_lossy(body));
    let title = text_of(&document, "title");
    let links = extract_links(&document, page_url);
    let mut forms = Vec::new();
    if let Ok(selector) = Selector::parse("form") {
        for form in document.select(&selector) {
            let raw_action = form.value().attr("action").unwrap_or("");
            let action = page_url
                .join(raw_action)
                .unwrap_or_else(|_| page_url.clone());
            let method = form
                .value()
                .attr("method")
                .unwrap_or("get")
                .to_ascii_lowercase();
            let in_scope = action
                .host_str()
                .is_some_and(|host| policy.host_allowed(host));
            forms.push(FormInfo {
                action: action.to_string(),
                method,
                source_page: page_url.to_string(),
                in_scope,
            });
        }
    }
    ParsedPage {
        title,
        links,
        forms,
    }
}

fn canonical(url: &Url) -> String {
    let mut url = url.clone();
    url.set_fragment(None);
    url.to_string()
}

fn text_of(document: &Html, selector: &str) -> Option<String> {
    let selector = Selector::parse(selector).ok()?;
    let text = document
        .select(&selector)
        .next()?
        .text()
        .collect::<String>()
        .trim()
        .to_owned();
    if text.is_empty() {
        return None;
    }
    let mut content = UntrustedContent::new("crawl_site", "title", text);
    content.sanitize_control_chars();
    Some(content.body)
}

fn extract_links(document: &Html, page_url: &Url) -> Vec<Url> {
    let mut links = Vec::new();
    for (selector, attribute) in [
        ("a[href]", "href"),
        ("form[action]", "action"),
        ("script[src]", "src"),
        ("link[href]", "href"),
    ] {
        let Ok(selector) = Selector::parse(selector) else {
            continue;
        };
        for element in document.select(&selector) {
            if let Some(raw) = element.value().attr(attribute) {
                if let Ok(resolved) = page_url.join(raw) {
                    links.push(resolved);
                }
            }
        }
    }
    links
}

async fn fetch_text(client: &ScopedHttpClient, url: &Url) -> Option<String> {
    if client.guard().check_url(url, &Method::GET).await.is_err() {
        return None;
    }
    let response = client.execute(ScopedRequest::get(url.clone())).await.ok()?;
    if !response.status.is_success() {
        return None;
    }
    Some(String::from_utf8_lossy(&response.body).into_owned())
}

async fn fetch_robots(client: &ScopedHttpClient, start: &Url) -> RobotsRules {
    let Ok(mut url) = start.join("/robots.txt") else {
        return RobotsRules::default();
    };
    url.set_query(None);
    match fetch_text(client, &url).await {
        Some(text) => RobotsRules::parse(&text),
        None => RobotsRules::default(),
    }
}

async fn fetch_sitemap(client: &ScopedHttpClient, start: &Url) -> Vec<Url> {
    let Ok(url) = start.join("/sitemap.xml") else {
        return Vec::new();
    };
    let Some(text) = fetch_text(client, &url).await else {
        return Vec::new();
    };
    let mut urls = Vec::new();
    let mut rest = text.as_str();
    while let Some(open) = rest.find("<loc>") {
        let after = &rest[open + 5..];
        let Some(close) = after.find("</loc>") else {
            break;
        };
        if let Ok(url) = Url::parse(after[..close].trim()) {
            urls.push(url);
        }
        rest = &after[close + 6..];
    }
    urls
}
