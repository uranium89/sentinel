//! Validates `plugin.json` and every referenced `SKILL.md` (frontmatter and
//! MCP tool-name references).

use std::path::{Path, PathBuf};

use serde_json::Value;

/// Tools registered in `SentinelServer` (keep in sync with `server.rs`).
const REGISTERED_TOOLS: &[&str] = &[
    "scope_define",
    "scope_check",
    "finding_create",
    "finding_update",
    "finding_list",
    "http_request",
    "crawl_site",
    "analyze_headers",
    "analyze_cookies",
    "tls_inspect",
    "fingerprint_tech",
    "report_generate",
];

/// Prefixes reserved for MCP tools, used to spot tool references in prose.
const TOOL_PREFIXES: &[&str] = &[
    "scope_",
    "finding_",
    "http_",
    "crawl_",
    "analyze_",
    "tls_",
    "fingerprint_",
    "report_",
];

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .unwrap()
}

fn frontmatter(content: &str) -> Option<&str> {
    let rest = content.strip_prefix("---\n")?;
    let end = rest.find("\n---")?;
    Some(&rest[..end])
}

fn looks_like_tool(name: &str) -> bool {
    TOOL_PREFIXES.iter().any(|prefix| name.starts_with(prefix))
        && name.contains('_')
        && name
            .chars()
            .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '_')
}

#[test]
fn plugin_manifest_lists_existing_valid_skills() {
    let root = repo_root();
    let manifest: Value =
        serde_json::from_str(&std::fs::read_to_string(root.join("plugin.json")).unwrap()).unwrap();
    assert_eq!(manifest["name"], "sentinel");
    assert_eq!(
        manifest["mcpServers"]["sentinel"]["command"],
        "sentinel-server"
    );

    let skills = manifest["skills"].as_array().expect("skills array");
    assert_ne!(skills.len(), 0);
    for skill in skills {
        let relative = skill.as_str().unwrap();
        let directory = root.join(relative);
        let skill_file = directory.join("SKILL.md");
        assert!(skill_file.exists(), "missing {}", skill_file.display());

        let content = std::fs::read_to_string(&skill_file).unwrap();
        let front = frontmatter(&content).unwrap_or_else(|| panic!("no frontmatter in {relative}"));
        assert!(front.contains("name:"), "no name in {relative}");
        assert!(
            front.contains("description:"),
            "no description in {relative}"
        );
        let expected_name = directory.file_name().unwrap().to_str().unwrap();
        assert!(
            front.contains(&format!("name: {expected_name}")),
            "{relative} frontmatter name must be {expected_name}"
        );
    }
}

#[test]
fn skills_only_reference_registered_tools() {
    let root = repo_root();
    let manifest: Value =
        serde_json::from_str(&std::fs::read_to_string(root.join("plugin.json")).unwrap()).unwrap();
    for skill in manifest["skills"].as_array().unwrap() {
        let relative = skill.as_str().unwrap();
        let content = std::fs::read_to_string(root.join(relative).join("SKILL.md")).unwrap();
        for (line_number, line) in content.lines().enumerate() {
            for (index, span) in line.split('`').enumerate() {
                if index % 2 == 0 {
                    continue;
                }
                let candidate = span.trim();
                if looks_like_tool(candidate) {
                    assert!(
                        REGISTERED_TOOLS.contains(&candidate),
                        "{relative}:{} references unregistered tool `{candidate}`",
                        line_number + 1
                    );
                }
            }
        }
    }
}
