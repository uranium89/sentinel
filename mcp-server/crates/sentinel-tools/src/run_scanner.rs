//! `run_scanner`: vetted external scanner wrapper (Nuclei, ZAP baseline).
//!
//! Safety rules: no shell ever, target validated by [`ScopeGuard`] before the
//! subprocess is spawned, fixed binary allowlist, curated template filters,
//! hard timeout, and `kill_on_drop(true)` (INV-7).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use schemars::JsonSchema;
use sentinel_core::{SentinelError, UntrustedContent};
use sentinel_scope::{Method, ScopedHttpClient};
use sentinel_store::AuditEntry;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

/// Embedded scanner profiles.
pub const DEFAULT_PROFILES: &str = include_str!("../../../rules/scanner-profiles.yaml");
/// Default scan timeout.
pub const DEFAULT_TIMEOUT_SECS: u64 = 300;
/// Hard maximum scan timeout.
pub const MAX_TIMEOUT_SECS: u64 = 900;
/// Cap on retained raw scanner output.
pub const MAX_RAW_OUTPUT_BYTES: usize = 64 * 1024;
/// Binaries the wrapper is allowed to execute.
pub const ALLOWED_BINARIES: &[&str] = &["nuclei", "zap-baseline.py"];

/// One curated scanner profile.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ScannerProfile {
    /// Scanner family (`nuclei` or `zap_baseline`).
    pub scanner: String,
    /// Human description.
    #[serde(default)]
    pub description: String,
    /// Included template tags.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Excluded template tags.
    #[serde(default)]
    pub exclude_tags: Vec<String>,
    /// Extra fixed arguments from the profile.
    #[serde(default)]
    pub extra_args: Vec<String>,
}

/// Root of the profile YAML file.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ScannerProfiles {
    /// Profiles by name.
    pub profiles: BTreeMap<String, ScannerProfile>,
}

/// Input for the `run_scanner` tool.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
pub struct RunScannerParams {
    /// `nuclei` or `zap_baseline`.
    pub scanner: String,
    /// Attested target URL.
    pub target_url: String,
    /// Profile name (defaults to `nuclei-passive` / `zap-baseline`).
    pub profile: Option<String>,
    /// Timeout in seconds (default 300, max 900).
    pub timeout_secs: Option<u64>,
}

/// Normalized scanner finding.
#[derive(Debug, Clone, Serialize)]
pub struct ScannerFinding {
    /// Template/plugin id.
    pub template_id: String,
    /// Human name.
    pub name: String,
    /// Severity label.
    pub severity: String,
    /// URL where the issue was observed.
    pub matched_at: String,
    /// Description.
    pub description: String,
}

/// Output of `run_scanner`.
#[derive(Debug, Clone, Serialize)]
pub struct ScannerOutput {
    /// Scanner family.
    pub scanner: String,
    /// Profile used.
    pub profile: String,
    /// Target URL.
    pub target: String,
    /// Process exit code.
    pub exit_code: Option<i32>,
    /// Whether the timeout fired.
    pub timed_out: bool,
    /// Normalized findings.
    pub findings: Vec<ScannerFinding>,
    /// Sanitized raw output (untrusted).
    pub raw_output: UntrustedContent,
    /// Audit records for the session log.
    #[serde(skip)]
    pub audit: Vec<AuditEntry>,
}

/// Load the embedded scanner profiles.
///
/// # Errors
///
/// Returns [`SentinelError::Internal`] when the embedded YAML is malformed.
pub fn load_profiles() -> Result<ScannerProfiles, SentinelError> {
    serde_yaml_ng::from_str(DEFAULT_PROFILES).map_err(|error| SentinelError::Internal {
        message: format!("invalid scanner profile list: {error}"),
    })
}

/// Build the binary name and exact argv for a profile.
///
/// # Errors
///
/// Returns [`SentinelError::InvalidInput`] for an unknown scanner family.
pub fn build_scanner_argv(
    profile: &ScannerProfile,
    target: &Url,
    rate_limit_rps: f64,
    output: Option<&Path>,
    timeout_secs: u64,
) -> Result<(String, Vec<String>), SentinelError> {
    let rate = format!("{:.0}", rate_limit_rps.max(1.0));
    match profile.scanner.as_str() {
        "nuclei" => {
            let mut args = vec![
                "-target".to_owned(),
                target.to_string(),
                "-jsonl".to_owned(),
                "-rl".to_owned(),
                rate,
                "-timeout".to_owned(),
                timeout_secs.min(60).to_string(),
                "-no-interactsh".to_owned(),
                "-disable-update-check".to_owned(),
                "-silent".to_owned(),
            ];
            if !profile.tags.is_empty() {
                args.push("-tags".to_owned());
                args.push(profile.tags.join(","));
            }
            if !profile.exclude_tags.is_empty() {
                args.push("-exclude-tags".to_owned());
                args.push(profile.exclude_tags.join(","));
            }
            args.extend(profile.extra_args.iter().cloned());
            Ok(("nuclei".to_owned(), args))
        }
        "zap_baseline" => {
            let output = output.ok_or_else(|| {
                SentinelError::invalid_input("zap baseline requires an output file")
            })?;
            let mut args = vec![
                "-t".to_owned(),
                target.to_string(),
                "-J".to_owned(),
                output.display().to_string(),
                "-m".to_owned(),
                timeout_secs.max(1).to_string(),
            ];
            args.extend(profile.extra_args.iter().cloned());
            Ok(("zap-baseline.py".to_owned(), args))
        }
        other => Err(SentinelError::invalid_input(format!(
            "unsupported scanner family {other:?}"
        ))),
    }
}

/// Run a scanner against an in-scope target.
///
/// # Errors
///
/// Returns [`SentinelError::ScopeViolation`]/[`SentinelError::SsrfBlocked`]
/// before spawning when the target is out of scope,
/// [`SentinelError::ScannerUnavailable`] when the binary is missing,
/// [`SentinelError::BudgetExhausted`] when the session budget is gone, and
/// [`SentinelError::ScannerError`] on process failure or timeout.
pub async fn run_scanner(
    client: &ScopedHttpClient,
    session_id: &str,
    params: RunScannerParams,
) -> Result<ScannerOutput, SentinelError> {
    let target = Url::parse(&params.target_url)
        .map_err(|error| SentinelError::invalid_input(format!("invalid URL: {error}")))?;
    // Scope check happens before anything is spawned.
    client.guard().check_url(&target, &Method::GET).await?;
    client.guard().acquire_request().await?;

    let profiles = load_profiles()?;
    let default_profile = match params.scanner.as_str() {
        "nuclei" => "nuclei-passive",
        "zap_baseline" => "zap-baseline",
        other => {
            return Err(SentinelError::invalid_input(format!(
                "unsupported scanner {other:?}; use nuclei or zap_baseline"
            )));
        }
    };
    let profile_name = params.profile.unwrap_or_else(|| default_profile.to_owned());
    let profile = profiles.profiles.get(&profile_name).ok_or_else(|| {
        SentinelError::invalid_input(format!("unknown scanner profile {profile_name:?}"))
    })?;
    if !ALLOWED_BINARIES.contains(&profile.scanner_binary()) {
        return Err(SentinelError::invalid_input(format!(
            "profile {profile_name:?} maps to a disallowed binary"
        )));
    }
    let timeout_secs = params
        .timeout_secs
        .unwrap_or(DEFAULT_TIMEOUT_SECS)
        .clamp(1, MAX_TIMEOUT_SECS);

    let output_path = std::env::temp_dir().join(format!(
        "sentinel-scanner-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos())
    ));
    let output_for_argv = if profile.scanner == "zap_baseline" {
        Some(output_path.as_path())
    } else {
        None
    };
    let (binary, args) = build_scanner_argv(
        profile,
        &target,
        client.guard().policy().rate_limit_rps,
        output_for_argv,
        timeout_secs,
    )?;

    let started = Instant::now();
    let process = execute(binary.as_ref(), &args, Duration::from_secs(timeout_secs)).await;
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let audit = AuditEntry::allowed(session_id, "run_scanner", "SCAN", target.as_str())
        .with_duration_ms(duration_ms);

    let (exit_code, stdout, stderr) = process?;

    let file_output = std::fs::read_to_string(&output_path).unwrap_or_default();
    let _ = std::fs::remove_file(&output_path);

    let findings = if profile.scanner == "zap_baseline" {
        parse_zap_json(&file_output)
    } else {
        parse_nuclei_jsonl(&stdout)
    };

    let mut raw = UntrustedContent::new(
        target.to_string(),
        "scanner-output",
        format!("{stdout}\n{stderr}"),
    );
    raw.truncated = raw.body.len() > MAX_RAW_OUTPUT_BYTES;
    if raw.truncated {
        raw.body = raw.body.chars().take(MAX_RAW_OUTPUT_BYTES).collect();
    }
    raw.sanitize_control_chars();

    Ok(ScannerOutput {
        scanner: profile.scanner.clone(),
        profile: profile_name,
        target: target.to_string(),
        exit_code,
        timed_out: false,
        findings,
        raw_output: raw,
        audit: vec![audit],
    })
}

impl ScannerProfile {
    /// Binary this profile is allowed to run.
    #[must_use]
    pub fn scanner_binary(&self) -> &str {
        match self.scanner.as_str() {
            "nuclei" => "nuclei",
            "zap_baseline" => "zap-baseline.py",
            _ => "",
        }
    }
}

/// Parse Nuclei JSONL output into normalized findings.
#[must_use]
pub fn parse_nuclei_jsonl(text: &str) -> Vec<ScannerFinding> {
    text.lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter_map(|value| {
            let template_id = value.get("template-id")?.as_str()?.to_owned();
            let info = value.get("info");
            Some(ScannerFinding {
                template_id: sanitize(&template_id),
                name: sanitize(
                    info.and_then(|info| info.get("name"))
                        .and_then(Value::as_str)
                        .unwrap_or_default(),
                ),
                severity: sanitize(
                    info.and_then(|info| info.get("severity"))
                        .and_then(Value::as_str)
                        .unwrap_or("unknown"),
                )
                .to_ascii_lowercase(),
                matched_at: sanitize(
                    value
                        .get("matched-at")
                        .and_then(Value::as_str)
                        .unwrap_or_default(),
                ),
                description: sanitize(
                    info.and_then(|info| info.get("description"))
                        .and_then(Value::as_str)
                        .unwrap_or_default(),
                ),
            })
        })
        .collect()
}

/// Parse an OWASP ZAP JSON report into normalized findings.
#[must_use]
pub fn parse_zap_json(text: &str) -> Vec<ScannerFinding> {
    let Ok(value) = serde_json::from_str::<Value>(text) else {
        return Vec::new();
    };
    let mut findings = Vec::new();
    let Some(sites) = value.get("site").and_then(Value::as_array) else {
        return findings;
    };
    for site in sites {
        let Some(alerts) = site.get("alerts").and_then(Value::as_array) else {
            continue;
        };
        for alert in alerts {
            let matched_at = alert
                .get("instances")
                .and_then(Value::as_array)
                .and_then(|instances| instances.first())
                .and_then(|instance| instance.get("uri"))
                .and_then(Value::as_str)
                .unwrap_or_default();
            findings.push(ScannerFinding {
                template_id: sanitize(
                    alert
                        .get("pluginid")
                        .map_or("", |id| id.as_str().unwrap_or("")),
                ),
                name: sanitize(
                    alert
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or_default(),
                ),
                severity: sanitize(
                    alert
                        .get("riskdesc")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown"),
                )
                .to_ascii_lowercase(),
                matched_at: sanitize(matched_at),
                description: sanitize(
                    alert
                        .get("desc")
                        .and_then(Value::as_str)
                        .unwrap_or_default(),
                ),
            });
        }
    }
    findings
}

fn sanitize(value: &str) -> String {
    let mut content = UntrustedContent::new("scanner", "field", value);
    content.sanitize_control_chars();
    content.body
}

async fn execute(
    binary: &Path,
    args: &[String],
    timeout: Duration,
) -> Result<(Option<i32>, String, String), SentinelError> {
    let child = tokio::process::Command::new(binary)
        .args(args)
        .kill_on_drop(true)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| match error.kind() {
            std::io::ErrorKind::NotFound => SentinelError::ScannerUnavailable {
                scanner: binary.display().to_string(),
            },
            _ => SentinelError::ScannerError {
                message: format!("failed to spawn {}: {error}", binary.display()),
            },
        })?;
    match tokio::time::timeout(timeout, child.wait_with_output()).await {
        Ok(Ok(output)) => Ok((
            output.status.code(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )),
        Ok(Err(error)) => Err(SentinelError::ScannerError {
            message: format!("scanner process failed: {error}"),
        }),
        Err(_) => Err(SentinelError::ScannerError {
            message: format!(
                "scanner timed out after {}s and was killed",
                timeout.as_secs()
            ),
        }),
    }
}

/// Resolve a binary from the allowlist to an absolute path on `PATH`.
///
/// # Errors
///
/// Returns [`SentinelError::ScannerUnavailable`] when the binary is missing.
pub fn resolve_binary(name: &str) -> Result<PathBuf, SentinelError> {
    if !ALLOWED_BINARIES.contains(&name) {
        return Err(SentinelError::invalid_input(format!(
            "binary {name:?} is not allowlisted"
        )));
    }
    let path = std::env::var_os("PATH").map_or_else(PathBuf::new, PathBuf::from);
    for directory in std::env::split_paths(&path) {
        let candidate = directory.join(name);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    Err(SentinelError::ScannerUnavailable {
        scanner: name.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{execute, parse_nuclei_jsonl};

    #[tokio::test]
    async fn missing_binary_maps_to_scanner_unavailable() {
        let error = execute(
            Path::new("/nonexistent/sentinel-nuclei-stub"),
            &[],
            std::time::Duration::from_secs(5),
        )
        .await
        .unwrap_err();
        assert!(matches!(
            error,
            sentinel_core::SentinelError::ScannerUnavailable { .. }
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stub_executable_receives_exact_argv_and_output_is_captured() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("sentinel-stub-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let stub = dir.join("nuclei");
        std::fs::write(
            &stub,
            "#!/bin/sh\nprintf 'ARG:%s\\n' \"$@\"\nprintf '{\"template-id\":\"x\",\"info\":{\"name\":\"n\",\"severity\":\"low\"},\"matched-at\":\"u\"}\\n'\n",
        )
        .unwrap();
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();

        let args = vec!["-target".to_owned(), "http://127.0.0.1/".to_owned()];
        let (_, stdout, _) = execute(&stub, &args, std::time::Duration::from_secs(10))
            .await
            .unwrap();
        assert!(stdout.contains("ARG:-target"));
        assert!(stdout.contains("ARG:http://127.0.0.1/"));
        let findings = parse_nuclei_jsonl(&stdout);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].template_id, "x");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
