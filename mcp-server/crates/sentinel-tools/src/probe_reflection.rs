//! `probe_reflection`: safe canary-based reflection and encoding checks.
//!
//! Only harmless alphanumeric canaries (optionally followed by the benign
//! punctuation set `'\"<>`) are sent - never executable payloads. Every
//! request goes through [`ScopedHttpClient`] and is audited.

use std::time::{SystemTime, UNIX_EPOCH};

use schemars::JsonSchema;
use sentinel_core::{SentinelError, UntrustedContent};
use sentinel_scope::{Method, ScopedHttpClient, ScopedRequest};
use sentinel_store::AuditEntry;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

/// Benign punctuation used only when `check_encoding` is enabled.
pub const ENCODING_SUFFIX: &str = "'\"<>";
/// Cap on reported reflection locations per parameter.
pub const MAX_LOCATIONS: usize = 10;

/// Input for the `probe_reflection` tool.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
pub struct ProbeReflectionParams {
    /// Target URL.
    pub url: String,
    /// HTTP method (default `GET` for query, `POST` for form/json).
    pub method: Option<String>,
    /// Parameter names to probe.
    pub params: Vec<String>,
    /// Where the canaries are injected: `query`, `form`, or `json`.
    pub location: String,
    /// Also send benign `'"<>` punctuation to inspect encoding.
    pub check_encoding: Option<bool>,
    /// Extra request headers (for example a resolved auth profile).
    pub headers: Option<std::collections::BTreeMap<String, String>>,
}

/// Where a canary was reflected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReflectionContext {
    /// HTML text node.
    HtmlText,
    /// Unquoted attribute value.
    HtmlAttributeUnquoted,
    /// Quoted attribute value.
    HtmlAttributeQuoted,
    /// Inside a script element.
    ScriptString,
    /// JSON value.
    JsonValue,
    /// Response header.
    Header,
}

/// One occurrence of a canary.
#[derive(Debug, Clone, Serialize)]
pub struct ReflectionLocation {
    /// Context classification.
    pub context: ReflectionContext,
    /// Header name when the occurrence was in a header.
    pub header: Option<String>,
    /// Redacted snippet around the canary.
    pub snippet: String,
}

/// Encoding observations for one parameter.
#[derive(Debug, Clone, Serialize)]
pub struct EncodingState {
    /// Whether encoding was checked (requires `check_encoding`).
    pub checked: bool,
    /// Special characters appear raw next to the canary.
    pub raw_special_chars: bool,
    /// Special characters appear HTML-encoded.
    pub encoded_special_chars: bool,
}

/// Result for one parameter.
#[derive(Debug, Clone, Serialize)]
pub struct Reflection {
    /// Parameter name.
    pub param: String,
    /// Canary sent.
    pub canary: String,
    /// Whether the canary came back.
    pub reflected: bool,
    /// Where it was reflected.
    pub locations: Vec<ReflectionLocation>,
    /// Encoding observations.
    pub encoding: EncodingState,
}

/// Output of `probe_reflection`.
#[derive(Debug, Clone, Serialize)]
pub struct ProbeReflectionOutput {
    /// Target URL (without canaries).
    pub url: String,
    /// Method used.
    pub method: String,
    /// Injection location.
    pub location: String,
    /// Per-parameter results.
    pub reflections: Vec<Reflection>,
    /// Number of requests sent.
    pub requests_sent: usize,
    /// Audit records for the session log.
    #[serde(skip)]
    pub audit: Vec<AuditEntry>,
}

/// Probe `params` on `url` with harmless canaries.
///
/// # Errors
///
/// Returns [`SentinelError`] for invalid URLs/parameters, scope violations,
/// rate-limit/budget exhaustion, or transport failures.
pub async fn probe_reflection(
    client: &ScopedHttpClient,
    session_id: &str,
    params: ProbeReflectionParams,
) -> Result<ProbeReflectionOutput, SentinelError> {
    let base = Url::parse(&params.url)
        .map_err(|error| SentinelError::invalid_input(format!("invalid URL: {error}")))?;
    let location = params.location.to_ascii_lowercase();
    if !matches!(location.as_str(), "query" | "form" | "json") {
        return Err(SentinelError::invalid_input(format!(
            "unknown location {:?}; use query, form, or json",
            params.location
        )));
    }
    if params.params.is_empty() {
        return Err(SentinelError::invalid_input(
            "at least one parameter name is required",
        ));
    }
    let default_method = if location == "query" {
        Method::GET
    } else {
        Method::POST
    };
    let method = match params.method.as_deref() {
        None => default_method,
        Some(raw) => Method::from_bytes(raw.to_ascii_uppercase().as_bytes()).map_err(|error| {
            SentinelError::invalid_input(format!("invalid method {raw:?}: {error}"))
        })?,
    };
    let check_encoding = params.check_encoding.unwrap_or(false);

    let mut reflections = Vec::new();
    let mut audit = Vec::new();
    let mut requests_sent = 0_usize;

    for (index, param) in params.params.iter().enumerate() {
        if param.trim().is_empty() {
            return Err(SentinelError::invalid_input(
                "parameter names must not be empty",
            ));
        }
        let canary = canary(index);
        let payload = if check_encoding {
            format!("{canary}{ENCODING_SUFFIX}")
        } else {
            canary.clone()
        };
        let mut request = build_request(&base, &method, &location, param, &payload)?;
        if let Some(headers) = &params.headers {
            for (name, value) in headers {
                request = request.with_header(name, value)?;
            }
        }
        let started = std::time::Instant::now();
        let response = client.execute(request).await?;
        requests_sent += 1;
        audit.push(
            AuditEntry::allowed(
                session_id,
                "probe_reflection",
                method.as_str(),
                base.as_str(),
            )
            .with_status(response.status.as_u16())
            .with_duration_ms(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)),
        );

        let body = String::from_utf8_lossy(&response.body).into_owned();
        reflections.push(summarize_reflection(
            param,
            canary,
            check_encoding,
            &body,
            &response,
        ));
    }

    Ok(ProbeReflectionOutput {
        url: base.to_string(),
        method: method.to_string(),
        location,
        reflections,
        requests_sent,
        audit,
    })
}

fn summarize_reflection(
    param: &str,
    canary: String,
    check_encoding: bool,
    body: &str,
    response: &sentinel_scope::ScopedResponse,
) -> Reflection {
    let mut locations: Vec<ReflectionLocation> = classify_body(body, &canary)
        .into_iter()
        .take(MAX_LOCATIONS)
        .collect();
    for (name, value) in &response.headers {
        if let Ok(value) = value.to_str() {
            if value.contains(&canary) && locations.len() < MAX_LOCATIONS {
                locations.push(ReflectionLocation {
                    context: ReflectionContext::Header,
                    header: Some(name.as_str().to_owned()),
                    snippet: snippet(value, &canary),
                });
            }
        }
    }
    let reflected = !locations.is_empty();
    let encoding = if check_encoding && reflected {
        encoding_state(body, &canary)
    } else {
        EncodingState {
            checked: check_encoding,
            raw_special_chars: false,
            encoded_special_chars: false,
        }
    };
    Reflection {
        param: param.to_owned(),
        canary,
        reflected,
        locations,
        encoding,
    }
}

fn canary(index: usize) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    let nanos = u64::try_from(nanos).unwrap_or(u64::MAX);
    format!("sntnl{:08x}{:02x}", nanos & 0xffff_ffff, index)
}

fn build_request(
    base: &Url,
    method: &Method,
    location: &str,
    param: &str,
    payload: &str,
) -> Result<ScopedRequest, SentinelError> {
    match location {
        "query" => {
            let mut url = base.clone();
            url.query_pairs_mut().append_pair(param, payload);
            Ok(ScopedRequest::new(method.clone(), url))
        }
        "form" => {
            let mut serializer = url::form_urlencoded::Serializer::new(String::new());
            serializer.append_pair(param, payload);
            let body = serializer.finish();
            Ok(ScopedRequest::new(method.clone(), base.clone())
                .with_header("content-type", "application/x-www-form-urlencoded")?
                .with_body(body.into_bytes()))
        }
        "json" => {
            let body = serde_json::json!({ param: payload }).to_string();
            Ok(ScopedRequest::new(method.clone(), base.clone())
                .with_header("content-type", "application/json")?
                .with_body(body.into_bytes()))
        }
        other => Err(SentinelError::invalid_input(format!(
            "unknown location {other:?}"
        ))),
    }
}

fn classify_body(body: &str, canary: &str) -> Vec<ReflectionLocation> {
    let is_json =
        body.trim_start().starts_with(['{', '[']) && serde_json::from_str::<Value>(body).is_ok();
    body.match_indices(canary)
        .map(|(index, _)| ReflectionLocation {
            context: if is_json {
                ReflectionContext::JsonValue
            } else {
                classify_context(body, index)
            },
            header: None,
            snippet: snippet(body, canary),
        })
        .collect()
}

fn classify_context(body: &str, index: usize) -> ReflectionContext {
    let prefix = &body[..index];
    let lower = prefix.to_ascii_lowercase();
    let last_script_open = lower.rfind("<script");
    let last_script_close = lower.rfind("</script");
    let inside_script = match (last_script_open, last_script_close) {
        (Some(open), Some(close)) => open > close,
        (Some(_), None) => true,
        _ => false,
    };
    if inside_script {
        return ReflectionContext::ScriptString;
    }
    let last_open = prefix.rfind('<');
    let last_close = prefix.rfind('>');
    let inside_tag = match (last_open, last_close) {
        (Some(open), Some(close)) => open > close,
        (Some(_), None) => true,
        _ => false,
    };
    if !inside_tag {
        return ReflectionContext::HtmlText;
    }
    let open = last_open.unwrap_or(0);
    let tag_prefix = &prefix[open..];
    let tag_name: String = tag_prefix
        .chars()
        .take_while(|ch| !ch.is_whitespace() && *ch != '>')
        .collect();
    if tag_name.to_ascii_lowercase().starts_with("<script") {
        return ReflectionContext::ScriptString;
    }
    let mut quote: Option<char> = None;
    for ch in tag_prefix.chars() {
        match ch {
            '\'' | '"' => {
                if quote == Some(ch) {
                    quote = None;
                } else if quote.is_none() {
                    quote = Some(ch);
                }
            }
            _ => {}
        }
    }
    if quote.is_some() {
        ReflectionContext::HtmlAttributeQuoted
    } else {
        ReflectionContext::HtmlAttributeUnquoted
    }
}

fn encoding_state(body: &str, canary: &str) -> EncodingState {
    let mut raw = false;
    let mut encoded = false;
    for (index, _) in body.match_indices(canary) {
        // Only the bytes that can belong to the injected punctuation suffix.
        let tail: String = body[index + canary.len()..]
            .chars()
            .take(ENCODING_SUFFIX.len() + 2)
            .collect::<String>();
        if tail.contains('\'') || tail.contains('"') || tail.contains('<') || tail.contains('>') {
            raw = true;
        }
        for marker in ["&#", "&quot;", "&lt;", "&gt;", "%22", "%27", "%3C", "%3E"] {
            if tail.contains(marker) {
                encoded = true;
            }
        }
    }
    EncodingState {
        checked: true,
        raw_special_chars: raw,
        encoded_special_chars: encoded,
    }
}

fn snippet(body: &str, canary: &str) -> String {
    let index = body.find(canary).unwrap_or(0);
    let start = body[..index]
        .char_indices()
        .rev()
        .nth(40)
        .map_or(0, |(offset, _)| offset);
    let end = body[index..]
        .char_indices()
        .nth(80)
        .map_or(body.len(), |(offset, _)| index + offset);
    let mut content = UntrustedContent::new("reflection", "snippet", &body[start..end]);
    content.sanitize_control_chars();
    content.body.replace('\n', "\\n")
}
