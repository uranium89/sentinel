//! `ingest_api_schema`: `OpenAPI` 3.x and `GraphQL` schema ingestion.
//!
//! Parsing is bounded: input size is capped, JSON/YAML nesting depth is
//! checked iteratively before walking, and every extracted string is
//! sanitized as [`UntrustedContent`].

use schemars::JsonSchema;
use sentinel_core::{SentinelError, UntrustedContent};
use sentinel_scope::{ScopedHttpClient, ScopedRequest};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

/// Cap on schema input size (2 MiB).
pub const MAX_SCHEMA_BYTES: usize = 2 * 1024 * 1024;
/// Cap on nesting depth accepted from a schema document.
pub const MAX_SCHEMA_DEPTH: usize = 64;
/// Cap on extracted routes.
pub const MAX_ROUTES: usize = 2000;

/// Input for `ingest_api_schema`.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
pub struct IngestApiSchemaParams {
    /// Schema document (JSON or YAML); mutually exclusive with `url`.
    pub content: Option<String>,
    /// In-scope URL to fetch the schema from.
    pub url: Option<String>,
    /// `openapi` or `graphql` (auto-detected when omitted).
    pub kind: Option<String>,
}

/// One normalized API route.
#[derive(Debug, Clone, Serialize)]
pub struct ApiRoute {
    /// HTTP method (`GET`, `POST`, `GRAPHQL`).
    pub method: String,
    /// Path or operation locator.
    pub path: String,
    /// Parameter or field names.
    pub params: Vec<String>,
    /// Security scheme names that may apply.
    pub security_schemes: Vec<String>,
    /// Whether the operation is deprecated.
    pub deprecated: bool,
    /// Operation id, when present.
    pub operation_id: Option<String>,
}

/// Normalized API inventory.
#[derive(Debug, Clone, Serialize)]
pub struct ApiSchemaInventory {
    /// Source (`inline` or URL).
    pub source: String,
    /// Detected schema kind.
    pub kind: String,
    /// API title, when available.
    pub title: Option<String>,
    /// API version, when available.
    pub version: Option<String>,
    /// Declared security scheme names.
    pub security_schemes: Vec<String>,
    /// Normalized routes.
    pub routes: Vec<ApiRoute>,
    /// Always true: schema text is target-controlled.
    pub untrusted: bool,
}

/// Ingest a schema from inline content or an in-scope URL.
///
/// # Errors
///
/// Returns [`SentinelError`] for invalid/oversized/too-deep documents,
/// unsupported schema kinds, or scope/transport failures when fetching.
pub async fn ingest_api_schema(
    client: Option<&ScopedHttpClient>,
    params: IngestApiSchemaParams,
) -> Result<ApiSchemaInventory, SentinelError> {
    let (source, content) = match (&params.content, &params.url) {
        (Some(content), None) => ("inline".to_owned(), content.clone()),
        (None, Some(url)) => {
            let client = client.ok_or_else(|| {
                SentinelError::invalid_input("fetching a schema URL requires an active scope")
            })?;
            let parsed = Url::parse(url)
                .map_err(|error| SentinelError::invalid_input(format!("invalid URL: {error}")))?;
            let response = client.execute(ScopedRequest::get(parsed)).await?;
            (
                url.clone(),
                String::from_utf8_lossy(&response.body).into_owned(),
            )
        }
        _ => {
            return Err(SentinelError::invalid_input(
                "provide exactly one of `content` or `url`",
            ));
        }
    };
    parse_schema(&source, &content, params.kind.as_deref())
}

/// Parse a schema document into a normalized inventory.
///
/// # Errors
///
/// See [`ingest_api_schema`].
pub fn parse_schema(
    source: &str,
    content: &str,
    kind: Option<&str>,
) -> Result<ApiSchemaInventory, SentinelError> {
    if content.len() > MAX_SCHEMA_BYTES {
        return Err(SentinelError::invalid_input(format!(
            "schema exceeds {MAX_SCHEMA_BYTES} bytes"
        )));
    }
    let trimmed = content.trim_start();
    let requested = kind.map(str::to_ascii_lowercase);
    // GraphQL SDL is not YAML/JSON: handle it before attempting to parse.
    let looks_like_sdl = requested.as_deref() != Some("openapi")
        && !trimmed.starts_with('{')
        && (content.contains("type Query")
            || content.contains("type Mutation")
            || content.contains("schema {"));
    if looks_like_sdl {
        return Ok(parse_graphql(source, &Value::Null, content));
    }
    let value: Value = if trimmed.starts_with('{') || trimmed.starts_with('[') {
        serde_json::from_str(content).map_err(|error| {
            SentinelError::invalid_input(format!("invalid JSON schema: {error}"))
        })?
    } else {
        serde_yaml_ng::from_str(content).map_err(|error| {
            SentinelError::invalid_input(format!("invalid YAML schema: {error}"))
        })?
    };
    check_depth(&value)?;

    let detected = detect_kind(&value, content, requested.as_deref());
    match detected.as_str() {
        "openapi" => parse_openapi(source, &value),
        "graphql" => Ok(parse_graphql(source, &value, content)),
        other => Err(SentinelError::invalid_input(format!(
            "unsupported schema kind {other:?}"
        ))),
    }
}

fn detect_kind(value: &Value, content: &str, requested: Option<&str>) -> String {
    if let Some(requested) = requested {
        return requested.to_owned();
    }
    if value.get("openapi").is_some() || value.get("swagger").is_some() {
        return "openapi".to_owned();
    }
    if value
        .get("data")
        .and_then(|data| data.get("__schema"))
        .is_some()
        || value.get("__schema").is_some()
    {
        return "graphql".to_owned();
    }
    if content.contains("type Query") || content.contains("schema {") {
        return "graphql".to_owned();
    }
    "openapi".to_owned()
}

fn check_depth(value: &Value) -> Result<(), SentinelError> {
    // Iterative walk: no recursion on attacker-controlled nesting.
    let mut stack = vec![(value, 1_usize)];
    while let Some((value, depth)) = stack.pop() {
        if depth > MAX_SCHEMA_DEPTH {
            return Err(SentinelError::invalid_input(format!(
                "schema nesting exceeds {MAX_SCHEMA_DEPTH} levels"
            )));
        }
        match value {
            Value::Object(map) => stack.extend(map.values().map(|child| (child, depth + 1))),
            Value::Array(items) => stack.extend(items.iter().map(|child| (child, depth + 1))),
            _ => {}
        }
    }
    Ok(())
}

fn sanitize(value: &str) -> String {
    let mut content = UntrustedContent::new("api-schema", "field", value);
    content.sanitize_control_chars();
    content.body
}

fn parse_openapi(source: &str, value: &Value) -> Result<ApiSchemaInventory, SentinelError> {
    let title = value
        .pointer("/info/title")
        .and_then(Value::as_str)
        .map(sanitize);
    let version = value
        .pointer("/info/version")
        .and_then(Value::as_str)
        .map(sanitize);
    let global_schemes = security_scheme_names(value);
    let global_security = security_requirements(value.get("security"));

    let mut routes = Vec::new();
    let Some(paths) = value.get("paths").and_then(Value::as_object) else {
        return Err(SentinelError::invalid_input(
            "OpenAPI document has no `paths` object",
        ));
    };
    for (path, operations) in paths {
        let Some(operations) = operations.as_object() else {
            continue;
        };
        let path_params = parameter_names(operations.get("parameters"));
        for (method, operation) in operations {
            let method_upper = method.to_ascii_uppercase();
            if !matches!(
                method_upper.as_str(),
                "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS" | "TRACE"
            ) {
                continue;
            }
            let mut params = path_params.clone();
            params.extend(parameter_names(operation.get("parameters")));
            let operation_security = security_requirements(operation.get("security"));
            let schemes = if operation_security.is_empty() {
                global_security.clone()
            } else {
                operation_security
            };
            routes.push(ApiRoute {
                method: method_upper,
                path: sanitize(path),
                params: params.into_iter().map(|param| sanitize(&param)).collect(),
                security_schemes: schemes,
                deprecated: operation
                    .get("deprecated")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                operation_id: operation
                    .get("operationId")
                    .and_then(Value::as_str)
                    .map(sanitize),
            });
            if routes.len() >= MAX_ROUTES {
                break;
            }
        }
        if routes.len() >= MAX_ROUTES {
            break;
        }
    }
    Ok(ApiSchemaInventory {
        source: sanitize(source),
        kind: "openapi".to_owned(),
        title,
        version,
        security_schemes: global_schemes,
        routes,
        untrusted: true,
    })
}

fn security_scheme_names(value: &Value) -> Vec<String> {
    value
        .pointer("/components/securitySchemes")
        .and_then(Value::as_object)
        .map(|schemes| schemes.keys().map(|name| sanitize(name)).collect())
        .unwrap_or_default()
}

fn security_requirements(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .map(|requirements| {
            requirements
                .iter()
                .filter_map(Value::as_object)
                .flat_map(|requirement| requirement.keys().map(|name| sanitize(name)))
                .collect()
        })
        .unwrap_or_default()
}

fn parameter_names(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .map(|parameters| {
            parameters
                .iter()
                .filter_map(|parameter| parameter.get("name").and_then(Value::as_str))
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn parse_graphql(source: &str, value: &Value, content: &str) -> ApiSchemaInventory {
    let schema = value
        .pointer("/data/__schema")
        .or_else(|| value.get("__schema"));
    if let Some(schema) = schema {
        let types = schema
            .get("types")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let mut routes = Vec::new();
        for type_value in &types {
            let kind = type_value.get("kind").and_then(Value::as_str).unwrap_or("");
            let name = type_value.get("name").and_then(Value::as_str).unwrap_or("");
            if !matches!(name, "Query" | "Mutation" | "Subscription") || kind != "OBJECT" {
                continue;
            }
            let fields = type_value
                .get("fields")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            for field in fields {
                let field_name = field.get("name").and_then(Value::as_str).unwrap_or("");
                let params: Vec<String> = field
                    .get("args")
                    .and_then(Value::as_array)
                    .map(|args| {
                        args.iter()
                            .filter_map(|arg| arg.get("name").and_then(Value::as_str))
                            .map(sanitize)
                            .collect()
                    })
                    .unwrap_or_default();
                routes.push(ApiRoute {
                    method: "GRAPHQL".to_owned(),
                    path: format!("/graphql#{name}.{}", sanitize(field_name)),
                    params,
                    security_schemes: Vec::new(),
                    deprecated: field
                        .get("isDeprecated")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    operation_id: Some(sanitize(field_name)),
                });
                if routes.len() >= MAX_ROUTES {
                    break;
                }
            }
        }
        return ApiSchemaInventory {
            source: sanitize(source),
            kind: "graphql".to_owned(),
            title: None,
            version: None,
            security_schemes: Vec::new(),
            routes,
            untrusted: true,
        };
    }

    // SDL: line-oriented, deliberately simple.
    let mut routes = Vec::new();
    let mut current: Option<String> = None;
    for line in content.lines() {
        let line = line.trim();
        if line.starts_with("type Query") || line.starts_with("type Mutation") {
            let name = if line.starts_with("type Query") {
                "Query"
            } else {
                "Mutation"
            };
            current = Some(name.to_owned());
            continue;
        }
        if line == "}" {
            current = None;
            continue;
        }
        if let Some(section) = &current {
            if let Some(field) = line.split(['(', ':', ' ']).next() {
                if !field.is_empty() && !field.starts_with('#') {
                    routes.push(ApiRoute {
                        method: "GRAPHQL".to_owned(),
                        path: format!("/graphql#{section}.{}", sanitize(field)),
                        params: Vec::new(),
                        security_schemes: Vec::new(),
                        deprecated: false,
                        operation_id: Some(sanitize(field)),
                    });
                }
            }
        }
    }
    ApiSchemaInventory {
        source: sanitize(source),
        kind: "graphql".to_owned(),
        title: None,
        version: None,
        security_schemes: Vec::new(),
        routes,
        untrusted: true,
    }
}
