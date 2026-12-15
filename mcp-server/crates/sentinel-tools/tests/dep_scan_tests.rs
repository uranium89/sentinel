//! Offline OSV advisory matching tests.

use sentinel_core::SentinelError;
use sentinel_tools::advisories::{AdvisoryIndex, DEFAULT_CACHE};
use sentinel_tools::scan_dependencies::{scan_dependencies, LibraryInput, ScanDependenciesParams};

fn library(name: &str, version: &str) -> LibraryInput {
    LibraryInput {
        name: name.to_owned(),
        version: version.to_owned(),
        source_url: None,
    }
}

#[test]
fn vulnerable_versions_match_and_patched_versions_do_not() {
    let index = AdvisoryIndex::load(DEFAULT_CACHE).unwrap();

    let jquery_old = index.match_library("jQuery", "3.4.1");
    assert!(!jquery_old.is_empty());
    assert!(jquery_old.iter().any(|advisory| advisory
        .aliases
        .iter()
        .any(|alias| alias == "CVE-2020-11022")));
    assert!(index.match_library("jquery", "3.7.1").is_empty());

    assert!(!index.match_library("lodash", "4.17.15").is_empty());
    assert!(index.match_library("lodash", "4.17.21").is_empty());

    // ansi-regex <5.0.1 OR >=6.0.0,<6.0.1
    assert!(!index.match_library("ansi-regex", "4.1.1").is_empty());
    assert!(index.match_library("ansi-regex", "5.0.1").is_empty());
    assert!(!index.match_library("ansi-regex", "6.0.0").is_empty());

    // Invalid versions never match.
    assert!(index.match_library("jquery", "not-a-version").is_empty());
}

#[tokio::test]
async fn scan_reports_ids_severity_fixed_versions_and_sri_hints() {
    let mut cdn = library("jquery", "3.4.1");
    cdn.source_url = Some("https://cdn.example/jquery.min.js".to_owned());
    let output = scan_dependencies(
        None,
        ScanDependenciesParams {
            libraries: vec![
                cdn,
                library("jquery", "3.7.1"),
                library("lodash", "4.17.15"),
            ],
            use_live_osv: None,
        },
    )
    .await
    .unwrap();

    assert_eq!(output.scanned, 3);
    assert_eq!(output.vulnerable_libraries, 2);
    assert!(!output.live_osv_used);
    assert!(output.matches.iter().any(|entry| entry.library == "jquery"
        && entry.aliases.contains(&"CVE-2020-11022".to_owned())
        && entry.severity == "medium"
        && entry.cwe.as_deref() == Some("CWE-79")));
    assert!(output.matches.iter().any(
        |entry| entry.library == "lodash" && entry.fixed_version.as_deref() == Some("4.17.19")
    ));
    assert!(!output
        .matches
        .iter()
        .any(|entry| entry.library == "jquery" && entry.version == "3.7.1"));
    assert!(output
        .matches
        .iter()
        .filter(|entry| entry.library == "jquery" && entry.version == "3.4.1")
        .all(|entry| entry.sri_hint.is_some()));
    assert!(output.unmatched.contains(&"jquery@3.7.1".to_owned()));
}

#[tokio::test]
async fn live_osv_requires_a_configured_client() {
    let error = scan_dependencies(
        None,
        ScanDependenciesParams {
            libraries: vec![library("jquery", "3.4.1")],
            use_live_osv: Some(true),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(error, SentinelError::InvalidInput { .. }));
}
