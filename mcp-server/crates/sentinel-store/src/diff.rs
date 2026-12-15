//! Finding diffing between two assessment runs (FR-8).

use std::collections::BTreeMap;

use sentinel_core::Finding;
use serde::Serialize;

/// One finding summarized for a delta report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeltaFinding {
    /// Finding id in its own session.
    pub id: String,
    /// Title.
    pub title: String,
    /// Current severity.
    pub severity: String,
    /// Baseline severity (only for persisting findings).
    pub baseline_severity: Option<String>,
    /// Deduplication fingerprint.
    pub fingerprint: String,
    /// Affected URLs.
    pub affected: Vec<String>,
}

/// Comparison between a baseline and a current run.
#[derive(Debug, Clone, Default, Serialize)]
pub struct FindingDelta {
    /// Findings in the current run but not the baseline.
    pub new_regressions: Vec<DeltaFinding>,
    /// Findings in the baseline but not the current run.
    pub fixed: Vec<DeltaFinding>,
    /// Findings present in both runs.
    pub persisting: Vec<DeltaFinding>,
}

impl FindingDelta {
    /// Counts per group: `(new_regressions, fixed, persisting)`.
    #[must_use]
    pub fn counts(&self) -> (usize, usize, usize) {
        (
            self.new_regressions.len(),
            self.fixed.len(),
            self.persisting.len(),
        )
    }
}

fn summarize(finding: &Finding, baseline_severity: Option<String>) -> DeltaFinding {
    DeltaFinding {
        id: finding.id.clone(),
        title: finding.title.clone(),
        severity: finding.severity.as_str().to_owned(),
        baseline_severity,
        fingerprint: finding.fingerprint.clone(),
        affected: finding.affected.iter().map(ToString::to_string).collect(),
    }
}

/// Match findings by fingerprint into regressions, fixes, and persistences.
///
/// When the same fingerprint appears more than once, the first occurrence in
/// the slice wins.
#[must_use]
pub fn diff_findings(baseline: &[Finding], current: &[Finding]) -> FindingDelta {
    let baseline_by_fingerprint: BTreeMap<&str, &Finding> = baseline
        .iter()
        .map(|finding| (finding.fingerprint.as_str(), finding))
        .collect();
    let current_by_fingerprint: BTreeMap<&str, &Finding> = current
        .iter()
        .map(|finding| (finding.fingerprint.as_str(), finding))
        .collect();

    let mut delta = FindingDelta::default();
    for (fingerprint, finding) in &current_by_fingerprint {
        match baseline_by_fingerprint.get(fingerprint) {
            Some(baseline_finding) => delta.persisting.push(summarize(
                finding,
                Some(baseline_finding.severity.as_str().to_owned()),
            )),
            None => delta.new_regressions.push(summarize(finding, None)),
        }
    }
    for (fingerprint, finding) in &baseline_by_fingerprint {
        if !current_by_fingerprint.contains_key(fingerprint) {
            delta.fixed.push(summarize(finding, None));
        }
    }
    delta
}

#[cfg(test)]
mod tests {
    use sentinel_core::{Finding, Severity};

    use super::diff_findings;

    fn finding(id: &str, fingerprint: &str, severity: Severity) -> Finding {
        let mut finding = Finding::draft(id, format!("Title {id}"), severity, fingerprint);
        finding.affected = vec![url::Url::parse("https://example.com/x").unwrap()];
        finding
    }

    #[test]
    fn groups_regressions_fixes_and_persistences() {
        let baseline = vec![
            finding("F-0001", "sha256:a", Severity::High),
            finding("F-0002", "sha256:b", Severity::Low),
        ];
        let current = vec![
            finding("F-0001", "sha256:a", Severity::Medium),
            finding("F-0003", "sha256:c", Severity::Critical),
        ];
        let delta = diff_findings(&baseline, &current);
        assert_eq!(delta.counts(), (1, 1, 1));
        assert_eq!(delta.new_regressions[0].fingerprint, "sha256:c");
        assert_eq!(delta.fixed[0].fingerprint, "sha256:b");
        assert_eq!(delta.persisting[0].fingerprint, "sha256:a");
        assert_eq!(
            delta.persisting[0].baseline_severity.as_deref(),
            Some("high")
        );
        assert_eq!(delta.persisting[0].severity, "medium");
    }
}
