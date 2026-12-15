//! Wrapper for target-derived (hostile) content.
//!
//! Everything fetched from a target is untrusted: it may contain prompt
//! injection, ANSI escapes, or control characters. `UntrustedContent` keeps
//! that data explicitly labeled (`untrusted: true`) and sanitized before it
//! can reach the agent (safety invariant INV-4).

use serde::{Deserialize, Serialize};
use serde_json::Value;

const fn untrusted_default() -> bool {
    true
}

/// A sanitized envelope around target-derived bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UntrustedContent {
    /// Always `true` for content produced by Sentinel. Serialized explicitly
    /// so a consumer can never mistake the body for trusted instructions.
    #[serde(default = "untrusted_default")]
    pub untrusted: bool,
    /// Where the content came from (URL or scanner identifier).
    pub source_url: String,
    /// MIME type or short description (`text/html`, `http_headers`, ...).
    pub content_type: String,
    /// Whether the body was cut off by a size limit.
    pub truncated: bool,
    /// Sanitized body text.
    pub body: String,
}

impl UntrustedContent {
    /// Wrap raw target content. The caller should call
    /// [`Self::sanitize_control_chars`] before returning it to the agent.
    #[must_use]
    pub fn new(
        source_url: impl Into<String>,
        content_type: impl Into<String>,
        body: impl Into<String>,
    ) -> Self {
        Self {
            untrusted: true,
            source_url: source_url.into(),
            content_type: content_type.into(),
            truncated: false,
            body: body.into(),
        }
    }

    /// Remove null bytes, ANSI escape sequences, and C0/C1 control characters,
    /// preserving newlines and tabs.
    pub fn sanitize_control_chars(&mut self) {
        self.body = strip_controls(&self.body);
    }

    /// JSON envelope returned to the MCP client.
    #[must_use]
    pub fn to_mcp_envelope(&self) -> Value {
        serde_json::json!({
            "untrusted": true,
            "source_url": self.source_url,
            "content_type": self.content_type,
            "truncated": self.truncated,
            "content": self.body,
        })
    }
}

fn strip_controls(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\u{1b}' => {
                // ESC: consume a CSI (`ESC [ ... final`) or OSC (`ESC ] ... BEL/ST`)
                // sequence entirely so no parameter bytes leak into the output.
                match chars.peek() {
                    Some('[') => {
                        chars.next();
                        for byte in chars.by_ref() {
                            if ('@'..='~').contains(&byte) {
                                break;
                            }
                        }
                    }
                    Some(']') => {
                        chars.next();
                        while let Some(byte) = chars.next() {
                            if byte == '\u{7}' {
                                break;
                            }
                            if byte == '\u{1b}' && chars.peek() == Some(&'\\') {
                                chars.next();
                                break;
                            }
                        }
                    }
                    _ => {}
                }
            }
            '\n' | '\t' => output.push(ch),
            '\r' => {}
            c if c.is_control() => {}
            c => output.push(c),
        }
    }
    output
}

#[cfg(test)]
mod tests {
    use super::UntrustedContent;

    #[test]
    fn strips_ansi_null_and_control_bytes() {
        let mut content = UntrustedContent::new(
            "https://example.com",
            "text/html",
            "hello\u{0}\u{1b}[31mred\u{1b}[0m\r\nworld\u{7}\t!",
        );
        content.sanitize_control_chars();
        assert_eq!(content.body, "hellored\nworld\t!");
        assert!(content.untrusted);
    }

    #[test]
    fn osc_sequences_are_removed() {
        let mut content = UntrustedContent::new(
            "https://example.com",
            "text/plain",
            "a\u{1b}]0;title\u{7}b\u{1b}]8;;https://evil\u{1b}\\c",
        );
        content.sanitize_control_chars();
        assert_eq!(content.body, "abc");
    }

    #[test]
    fn envelope_is_labeled_untrusted() {
        let content = UntrustedContent::new("https://example.com", "text/plain", "body");
        let envelope = content.to_mcp_envelope();
        assert_eq!(envelope["untrusted"], true);
        assert_eq!(envelope["content"], "body");
    }
}
