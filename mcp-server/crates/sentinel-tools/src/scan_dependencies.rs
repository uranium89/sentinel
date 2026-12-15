//! `scan_dependencies`: match detected JS libraries against OSV advisories.
//!
//! Offline by default (embedded cache). Live OSV queries are opt-in and go
//! through `sentinel_scope::OsvClient`, which can only reach `api.osv.dev` -
//! never a target host.

use schemars::JsonSchema;
use sentinel_core::SentinelError;
use sentinel_scope::OsvClient;
use serde::{Deserialize, Serialize};

use crate::advisories::{AdvisoryIndex, DEFAULT_CACHE};

/// One detected library.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
pub struct LibraryInput {
    /// Package name (`jquery`, `lodash`).
    pub name: String,
    /// Detected version.
    pub version: String,
    /// Where the script was loaded from, when known.
    pub source_url: Option<String>,
}

/// Input for the `scan_dependencies` tool.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
pub struct ScanDependenciesParams {
    /// Libraries to check.
    pub libraries: Vec<LibraryInput>,
    /// Query the live OSV API in addition to the offline cache.
    pub use_live_osv: Option<bool>,
}

/// One advisory match.
#[derive(Debug, Clone, Serialize)]
pub struct DependencyMatch {
    /// Library name.
    pub library: String,
    /// Tested version.
    pub version: String,
    /// Advisory id.
    pub advisory_id: String,
    /// CVE/GHSA aliases.
    pub aliases: Vec<String>,
    /// Severity label.
    pub severity: String,
    /// Related CWE.
    pub cwe: Option<String>,
    /// Summary.
    pub summary: String,
    /// First patched version.
    pub fixed_version: Option<String>,
    /// Advisory references.
    pub references: Vec<String>,
    /// Subresource-integrity hint for externally loaded scripts.
    pub sri_hint: Option<String>,
}

/// Output of `scan_dependencies`.
#[derive(Debug, Clone, Serialize)]
pub struct DependencyScanOutput {
    /// Number of libraries checked.
    pub scanned: usize,
    /// Number of distinct vulnerable libraries.
    pub vulnerable_libraries: usize,
    /// Advisory matches.
    pub matches: Vec<DependencyMatch>,
    /// `name@version` entries with no match.
    pub unmatched: Vec<String>,
    /// Whether live OSV was queried.
    pub live_osv_used: bool,
}

/// Scan libraries against the offline cache and, optionally, live OSV.
///
/// # Errors
///
/// Returns [`SentinelError`] for an invalid cache, malformed library input, or
/// (when `use_live_osv` is set) a missing/failing OSV client.
pub async fn scan_dependencies(
    osv: Option<&OsvClient>,
    params: ScanDependenciesParams,
) -> Result<DependencyScanOutput, SentinelError> {
    let index = AdvisoryIndex::load(DEFAULT_CACHE)?;
    let live_osv_used = params.use_live_osv.unwrap_or(false);
    let mut matches = Vec::new();
    let mut unmatched = Vec::new();
    let mut matched_by_library: std::collections::BTreeMap<String, usize> =
        std::collections::BTreeMap::new();

    for library in &params.libraries {
        let found = index.match_library(&library.name, &library.version);
        if found.is_empty() {
            unmatched.push(format!("{}@{}", library.name, library.version));
        } else {
            *matched_by_library
                .entry(library.name.to_ascii_lowercase())
                .or_insert(0) += 1;
        }
        for advisory in found {
            matches.push(DependencyMatch {
                library: library.name.clone(),
                version: library.version.clone(),
                advisory_id: advisory.id.clone(),
                aliases: advisory.aliases.clone(),
                severity: advisory.severity.clone(),
                cwe: advisory.cwe.clone(),
                summary: advisory.summary.clone(),
                fixed_version: advisory.fixed_version.clone(),
                references: advisory.references.clone(),
                sri_hint: library.source_url.as_ref().map(|url| {
                    format!(
                        "Verify Subresource Integrity for {url}: require an integrity attribute \
                         and pin the CDN script before trusting it."
                    )
                }),
            });
        }
    }

    if live_osv_used {
        let client = osv.ok_or_else(|| {
            SentinelError::invalid_input("live OSV requested but no OSV client is configured")
        })?;
        let queries = params
            .libraries
            .iter()
            .map(|library| sentinel_scope::OsvQuery {
                package: sentinel_scope::OsvPackage {
                    name: library.name.clone(),
                    ecosystem: "npm".to_owned(),
                },
                version: library.version.clone(),
            })
            .collect();
        let results = client.query_batch(queries).await?;
        for (library, vulns) in params.libraries.iter().zip(results) {
            for vuln in vulns {
                if matches.iter().any(|existing| {
                    existing.advisory_id == vuln.id && existing.library == library.name
                }) {
                    continue;
                }
                matches.push(DependencyMatch {
                    library: library.name.clone(),
                    version: library.version.clone(),
                    advisory_id: vuln.id,
                    aliases: vuln.aliases,
                    severity: "unknown".to_owned(),
                    cwe: None,
                    summary: vuln.summary.unwrap_or_default(),
                    fixed_version: None,
                    references: vuln
                        .references
                        .into_iter()
                        .map(|reference| reference.url)
                        .collect(),
                    sri_hint: None,
                });
            }
        }
    }

    Ok(DependencyScanOutput {
        scanned: params.libraries.len(),
        vulnerable_libraries: matched_by_library.len(),
        matches,
        unmatched,
        live_osv_used,
    })
}
