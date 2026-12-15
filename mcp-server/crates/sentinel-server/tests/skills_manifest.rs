//! Validates `plugin.json` and every referenced `SKILL.md` (frontmatter and
//! MCP tool-name references).

use std::path::{Path, PathBuf};

use serde_json::Value;

use sentinel_server::server::TOOL_NAMES as REGISTERED_TOOLS;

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

/// PDR Section 6 defines exactly these ten methodology skills.
const PDR_SKILLS: &[&str] = &[
    "web-security-assessment",
    "recon-and-scoping",
    "headers-cookies-tls",
    "report-writing",
    "dependency-and-supply-chain",
    "injection-and-xss-review",
    "api-security-review",
    "auth-and-session-review",
    "access-control-review",
    "triage-and-verification",
];

#[test]
fn all_ten_pdr_skills_are_registered() {
    let root = repo_root();
    let manifest: Value =
        serde_json::from_str(&std::fs::read_to_string(root.join("plugin.json")).unwrap()).unwrap();
    let registered: Vec<&str> = manifest["skills"]
        .as_array()
        .unwrap()
        .iter()
        .map(|skill| skill.as_str().unwrap())
        .collect();
    for skill in PDR_SKILLS {
        let path = format!("skills/{skill}");
        assert!(registered.contains(&path.as_str()), "missing skill {path}");
        assert!(root.join(&path).join("SKILL.md").exists());
    }
    assert_eq!(registered.len(), PDR_SKILLS.len());
}
