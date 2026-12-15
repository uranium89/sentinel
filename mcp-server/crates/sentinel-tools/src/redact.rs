//! Secret and PII redaction for evidence and reports (INV-5).
//!
//! Patterns are applied in order; the output never contains a matched
//! credential, cookie value, JWT, API key, query secret, email, or SSN.

use std::sync::LazyLock;

use regex::Regex;

struct Rule {
    pattern: Regex,
    replacement: &'static str,
}

fn rules() -> &'static [Rule] {
    static RULES: LazyLock<Vec<Rule>> = LazyLock::new(|| {
        let rule = |pattern: &str, replacement: &'static str| Rule {
            pattern: Regex::new(pattern).expect("static redaction regex"),
            replacement,
        };
        vec![
            // Authorization headers (Bearer/Basic/Digest).
            rule(
                r"(?i)(authorization\s*:\s*(?:bearer|basic|digest)\s+)[^\s,;]+",
                "$1[REDACTED]",
            ),
            // Standalone bearer tokens.
            rule(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]{8,}", "$1 [REDACTED]"),
            // Cookie and Set-Cookie header values.
            rule(
                r"(?i)\b(cookie|set-cookie)\s*:\s*[^\r\n]+",
                "$1: [REDACTED]",
            ),
            // JWTs.
            rule(
                r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b",
                "[REDACTED-JWT]",
            ),
            // Well-known API key shapes.
            rule(r"\b(?:sk|pk|rk)-[A-Za-z0-9_-]{16,}", "[REDACTED-API-KEY]"),
            rule(r"\bghp_[A-Za-z0-9]{20,}", "[REDACTED-API-KEY]"),
            rule(r"\bAKIA[0-9A-Z]{16}\b", "[REDACTED-API-KEY]"),
            // Query-string secrets.
            rule(
                r"(?i)([?&;](?:token|access_token|refresh_token|id_token|password|passwd|secret|api_key|apikey|key)=)[^&#\s]+",
                "$1[REDACTED]",
            ),
            // PII.
            rule(
                r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
                "[REDACTED-EMAIL]",
            ),
            rule(r"\b\d{3}-\d{2}-\d{4}\b", "[REDACTED-SSN]"),
        ]
    });
    &RULES
}

/// Redact credentials and PII from `input`.
#[must_use]
pub fn redact_sensitive(input: &str) -> String {
    let mut output = input.to_owned();
    for rule in rules() {
        output = rule
            .pattern
            .replace_all(&output, rule.replacement)
            .into_owned();
    }
    output
}

/// Recursively redact every string in a JSON value.
pub fn redact_json(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::String(text) => *text = redact_sensitive(text),
        serde_json::Value::Array(items) => items.iter_mut().for_each(redact_json),
        serde_json::Value::Object(map) => map.values_mut().for_each(redact_json),
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {}
    }
}

#[cfg(test)]
mod tests {
    use super::{redact_json, redact_sensitive};

    #[test]
    fn redacts_credentials_and_pii() {
        let input = concat!(
            "GET /api?token=abc123&page=2 HTTP/1.1\n",
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U\n",
            "Cookie: session=supersecret; theme=dark\n",
            "Set-Cookie: auth=abc; HttpOnly\n",
            "X-Api-Key: sk-abcdefghijklmnopqrstuvwx\n",
            "AWS: AKIAIOSFODNN7EXAMPLE github: ghp_abcdefghijklmnopqrstuvwxyz0123456789\n",
            "contact: analyst@example.com ssn: 123-45-6789\n"
        );
        let output = redact_sensitive(input);
        for secret in [
            "abc123",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0",
            "supersecret",
            "sk-abcdefghijklmnopqrstuvwx",
            "AKIAIOSFODNN7EXAMPLE",
            "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
            "analyst@example.com",
            "123-45-6789",
        ] {
            assert!(!output.contains(secret), "leaked {secret:?} in {output}");
        }
        assert!(output.contains("page=2"));
        assert!(output.contains("Bearer [REDACTED]"));
    }

    #[test]
    fn leaves_benign_text_untouched() {
        let input = "The server returned 404 for /missing (no secrets here).";
        assert_eq!(redact_sensitive(input), input);
    }

    #[test]
    fn redacts_json_recursively() {
        let mut value = serde_json::json!({
            "headers": {"authorization": "Bearer abcdefghijklmnop"},
            "urls": ["https://example.com/?password=hunter2"],
            "count": 2
        });
        redact_json(&mut value);
        let text = value.to_string();
        assert!(!text.contains("abcdefghijklmnop"));
        assert!(!text.contains("hunter2"));
        assert_eq!(value["count"], 2);
    }
}
