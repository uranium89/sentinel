//! Resumable, local-first session persistence.
//!
//! Layout: `<data_dir>/<session_id>/` containing `scope.json`,
//! `findings.json`, and an append-only `audit.jsonl`. Writes are atomic
//! (temp file + fsync + rename) so a crash never leaves a half-written file.

use std::io::Write;
use std::path::{Path, PathBuf};

use chrono::Utc;
use sentinel_core::{Finding, FindingStatus, ScopePolicy, SentinelError};

use crate::audit::AuditEntry;
use crate::findings::{fingerprint, is_active, FindingFilter, FindingUpdate, NewFinding};

const SCOPE_FILE: &str = "scope.json";
const FINDINGS_FILE: &str = "findings.json";
const AUDIT_FILE: &str = "audit.jsonl";

/// A resumable assessment session.
#[derive(Debug)]
pub struct SessionStore {
    session_id: String,
    root: PathBuf,
    scope: Option<ScopePolicy>,
    findings: Vec<Finding>,
    next_finding_seq: u32,
}

impl SessionStore {
    /// Open (or create) a session directory and load its state.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::InvalidInput`] for a malformed session id
    /// (path traversal is rejected) and [`SentinelError::Internal`] on I/O or
    /// parse failures.
    pub fn open(data_dir: impl AsRef<Path>, session_id: &str) -> Result<Self, SentinelError> {
        let root = data_dir.as_ref().join(session_id);
        validate_session_id(session_id)?;
        std::fs::create_dir_all(&root).map_err(|error| io_error(&error))?;
        Self::from_root(root, session_id)
    }

    /// Load an existing session without creating or modifying anything.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::InvalidInput`] for a malformed session id,
    /// [`SentinelError::NotFound`] when the session does not exist, and
    /// [`SentinelError::Internal`] for unreadable or corrupt state.
    pub fn load_existing(
        data_dir: impl AsRef<Path>,
        session_id: &str,
    ) -> Result<Self, SentinelError> {
        validate_session_id(session_id)?;
        let root = data_dir.as_ref().join(session_id);
        if !root.is_dir() {
            return Err(SentinelError::NotFound {
                message: format!("session {session_id}"),
            });
        }
        Self::from_root(root, session_id)
    }

    fn from_root(root: PathBuf, session_id: &str) -> Result<Self, SentinelError> {
        let scope = read_json(&root.join(SCOPE_FILE))?;
        let findings: Vec<Finding> = read_json(&root.join(FINDINGS_FILE))?.unwrap_or_default();
        let next_finding_seq = findings
            .iter()
            .filter_map(|finding| finding.id.strip_prefix("F-"))
            .filter_map(|number| number.parse::<u32>().ok())
            .max()
            .unwrap_or(0)
            + 1;

        Ok(Self {
            session_id: session_id.to_owned(),
            root,
            scope,
            findings,
            next_finding_seq,
        })
    }

    /// Create a session with a validated scope policy.
    ///
    /// # Errors
    ///
    /// Same as [`Self::open`], plus [`SentinelError::InvalidInput`] when the
    /// scope policy fails validation.
    pub fn create(
        data_dir: impl AsRef<Path>,
        session_id: &str,
        scope: ScopePolicy,
    ) -> Result<Self, SentinelError> {
        let mut store = Self::open(data_dir, session_id)?;
        store.set_scope(scope)?;
        Ok(store)
    }

    /// Default data directory (`$XDG_DATA_HOME/sentinel/sessions` or
    /// `$HOME/.local/share/sentinel/sessions`).
    #[must_use]
    pub fn default_data_dir() -> PathBuf {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME") {
            return PathBuf::from(xdg).join("sentinel").join("sessions");
        }
        let home = std::env::var_os("HOME").map_or_else(PathBuf::new, PathBuf::from);
        home.join(".local/share/sentinel/sessions")
    }

    /// Session identifier.
    #[must_use]
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Session directory.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Stored scope policy, when configured.
    #[must_use]
    pub fn scope(&self) -> Option<&ScopePolicy> {
        self.scope.as_ref()
    }

    /// Validate and persist a scope policy.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::InvalidInput`] when the policy is invalid and
    /// [`SentinelError::Internal`] on write failure.
    pub fn set_scope(&mut self, scope: ScopePolicy) -> Result<(), SentinelError> {
        scope.validate()?;
        write_json(&self.root.join(SCOPE_FILE), &scope)?;
        self.scope = Some(scope);
        Ok(())
    }

    /// All findings in this session.
    #[must_use]
    pub fn findings(&self) -> &[Finding] {
        &self.findings
    }

    /// One finding by id.
    #[must_use]
    pub fn get_finding(&self, id: &str) -> Option<&Finding> {
        self.findings.iter().find(|finding| finding.id == id)
    }

    /// Create a finding or merge into an active one with the same
    /// fingerprint.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::Internal`] when the findings file cannot be
    /// written.
    pub fn create_finding(&mut self, input: NewFinding) -> Result<Finding, SentinelError> {
        let new_fingerprint = fingerprint(&input);

        if let Some(existing) = self
            .findings
            .iter_mut()
            .find(|finding| finding.fingerprint == new_fingerprint && is_active(finding))
        {
            for url in input.affected {
                if !existing.affected.contains(&url) {
                    existing.affected.push(url);
                }
            }
            for evidence in input.evidence {
                if !existing.evidence.contains(&evidence) {
                    existing.evidence.push(evidence);
                }
            }
            existing.severity = existing.severity.max(input.severity);
            existing.confidence = existing.confidence.max(input.confidence);
            existing.updated_at = Utc::now();
            let merged = existing.clone();
            self.save_findings()?;
            return Ok(merged);
        }

        let now = Utc::now();
        let finding = Finding {
            id: format!("F-{:04}", self.next_finding_seq),
            title: input.title,
            category: input.category,
            cwe: input.cwe,
            severity: input.severity,
            confidence: input.confidence,
            affected: input.affected,
            evidence: input.evidence,
            description: input.description,
            impact: input.impact,
            remediation: input.remediation,
            references: input.references,
            status: FindingStatus::Draft,
            created_at: now,
            updated_at: now,
            fingerprint: new_fingerprint,
        };
        self.next_finding_seq += 1;
        self.findings.push(finding.clone());
        self.save_findings()?;
        Ok(finding)
    }

    /// Update an existing finding.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::NotFound`] for an unknown id and
    /// [`SentinelError::Internal`] on write failure.
    pub fn update_finding(
        &mut self,
        id: &str,
        update: FindingUpdate,
    ) -> Result<Finding, SentinelError> {
        let finding = self
            .findings
            .iter_mut()
            .find(|finding| finding.id == id)
            .ok_or_else(|| SentinelError::NotFound {
                message: format!("finding {id}"),
            })?;
        if let Some(status) = update.status {
            finding.status = status;
        }
        if let Some(severity) = update.severity {
            finding.severity = severity;
        }
        if let Some(confidence) = update.confidence {
            finding.confidence = confidence;
        }
        if let Some(description) = update.description {
            finding.description = description;
        }
        for evidence in update.add_evidence {
            if !finding.evidence.contains(&evidence) {
                finding.evidence.push(evidence);
            }
        }
        finding.updated_at = Utc::now();
        let updated = finding.clone();
        self.save_findings()?;
        Ok(updated)
    }

    /// Findings matching `filter`.
    #[must_use]
    pub fn list_findings(&self, filter: &FindingFilter) -> Vec<&Finding> {
        self.findings
            .iter()
            .filter(|finding| filter.matches(finding))
            .collect()
    }

    /// Append one audit entry (never rewrites earlier entries).
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::Internal`] on I/O or serialization failure.
    pub fn append_audit(&self, entry: &AuditEntry) -> Result<(), SentinelError> {
        let line = serde_json::to_string(entry).map_err(|error| SentinelError::Internal {
            message: format!("failed to serialize audit entry: {error}"),
        })?;
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.root.join(AUDIT_FILE))
            .map_err(|error| io_error(&error))?;
        writeln!(file, "{line}").map_err(|error| io_error(&error))?;
        file.sync_all().map_err(|error| io_error(&error))?;
        Ok(())
    }

    /// Read the full audit log.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::Internal`] on I/O or parse failure.
    pub fn read_audit(&self) -> Result<Vec<AuditEntry>, SentinelError> {
        let path = self.root.join(AUDIT_FILE);
        if !path.exists() {
            return Ok(Vec::new());
        }
        let content = std::fs::read_to_string(&path).map_err(|error| io_error(&error))?;
        content
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| {
                serde_json::from_str(line).map_err(|error| SentinelError::Internal {
                    message: format!("corrupt audit log: {error}"),
                })
            })
            .collect()
    }

    fn save_findings(&self) -> Result<(), SentinelError> {
        write_json(&self.root.join(FINDINGS_FILE), &self.findings)
    }
}

fn validate_session_id(session_id: &str) -> Result<(), SentinelError> {
    let valid = !session_id.is_empty()
        && session_id
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-');
    if valid {
        Ok(())
    } else {
        Err(SentinelError::invalid_input(format!(
            "invalid session id {session_id:?}: expected [A-Za-z0-9_-]+"
        )))
    }
}

fn io_error(error: &std::io::Error) -> SentinelError {
    SentinelError::Internal {
        message: format!("session store I/O error: {error}"),
    }
}

fn write_json<T: serde::Serialize>(path: &Path, value: &T) -> Result<(), SentinelError> {
    let bytes = serde_json::to_vec_pretty(value).map_err(|error| SentinelError::Internal {
        message: format!("failed to serialize {}: {error}", path.display()),
    })?;
    atomic_write(path, &bytes)
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Option<T>, SentinelError> {
    if !path.exists() {
        return Ok(None);
    }
    let content = std::fs::read_to_string(path).map_err(|error| io_error(&error))?;
    let value = serde_json::from_str(&content).map_err(|error| SentinelError::Internal {
        message: format!("corrupt {}: {error}", path.display()),
    })?;
    Ok(Some(value))
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), SentinelError> {
    let file_name = path
        .file_name()
        .map_or_else(|| "file".into(), |name| name.to_string_lossy());
    let temp = path.with_file_name(format!("{file_name}.tmp"));
    {
        let mut file = std::fs::File::create(&temp).map_err(|error| io_error(&error))?;
        file.write_all(bytes).map_err(|error| io_error(&error))?;
        file.sync_all().map_err(|error| io_error(&error))?;
    }
    std::fs::rename(&temp, path).map_err(|error| io_error(&error))
}
