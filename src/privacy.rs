use anyhow::{Result, ensure};
use regex::Regex;
use serde_json::Value;
use std::sync::LazyLock;

static DENY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?ix)-----BEGIN[^\r\n]{0,40}PRIVATE\s+KEY|\b(?:bearer|basic)\s+[a-z0-9+/_.=-]{8,}|",
        r"\b(?:sk-(?:or-)?[a-z0-9_-]{12,}|(?:gh[pousr]_|github_pat_|xox[baprs]-)[a-z0-9_-]{10,}|AKIA[A-Z0-9]{16})\b|",
        r"\beyJ[a-z0-9_-]{8,}\.[a-z0-9_-]{8,}\.[a-z0-9_-]{8,}|",
        r#"\b(?:api[-_\s]?key|password|passwd|client[-_\s]?secret|access[-_\s]?token|refresh[-_\s]?token|authorization|secret|token)\s*["']?\s*[:=]\s*["']?[^\s,;}]"#,
        r"|[a-z][a-z0-9+.-]*://[^/\s:]+:[^/@\s]+@|(?:[a-z]:[\\/]|\\\\)[a-z0-9_]|",
        r"\b[a-z0-9_.+-]+@[a-z0-9.-]+\.[a-z]{2,}\b"
    )).expect("redaction rules compile")
});

pub fn check_text(value: &str) -> Result<()> {
    // Bound before matching and never return the offending text.
    ensure!(
        !DENY.is_match(value),
        "redaction-pattern violation (content withheld)"
    );
    Ok(())
}

/// Extensions that identify ordinary source or documentation files. A file with
/// one of these is not a configuration store, even when its stem is "config",
/// "auth" or "accounts"; its text is still scanned for real secrets.
const SOURCE_EXTENSIONS: &[&str] = &[
    "rs", "py", "js", "ts", "tsx", "jsx", "go", "c", "h", "cc", "cpp", "hpp", "java", "kt",
    "rb", "php", "cs", "swift", "m", "lua", "sh", "bash", "ps1", "psm1", "pl", "scala",
    "clj", "ex", "exs", "erl", "hs", "ml", "nim", "zig", "v", "md", "rst",
];

pub fn check_path(path: &str) -> Result<()> {
    check_text(path)?;
    for part in path.split('/') {
        let p = part.to_ascii_lowercase();
        let stem = p.split('.').next().unwrap_or_default();
        let extension = p.rsplit_once('.').map(|(_, ext)| ext).unwrap_or_default();
        // The bare-stem rule targets configuration files and credential stores
        // (a `config` directory, an extensionless `auth` file). An ordinary
        // source file such as `src/config.rs` is not one, so the stem rule is
        // skipped for source extensions; every other rule below, and content
        // detection, still applies to it.
        let source_like = SOURCE_EXTENSIONS.contains(&extension);
        ensure!(
            !p.starts_with(".env")
                && !p.starts_with("id_rsa")
                && !p.starts_with("id_ed25519")
                && !p.starts_with(".ssh")
                && ![
                    "credential",
                    "secret",
                    "token",
                    "password",
                    "private",
                    "sensitive",
                    "confidential",
                    "keyring",
                    "id_ecdsa"
                ]
                .iter()
                .any(|s| p.contains(s))
                && (source_like || !["config", "auth", "accounts"].contains(&stem))
                && ![
                    ".key", ".pem", ".p12", ".pfx", ".kdbx", ".pdf", ".docx", ".xlsx", ".pptx",
                    ".eml", ".sqlite", ".duckdb"
                ]
                .iter()
                .any(|s| p.ends_with(s)),
            "redaction-pattern violation (path withheld)"
        );
    }
    Ok(())
}

pub(crate) fn visit_text(value: &Value, check: &impl Fn(&str) -> Result<()>) -> Result<()> {
    match value {
        Value::String(s) => check(s)?,
        Value::Array(items) => {
            for item in items {
                visit_text(item, check)?;
            }
        }
        Value::Object(map) => {
            for (key, item) in map {
                check(key)?;
                visit_text(item, check)?;
            }
        }
        _ => (),
    }
    Ok(())
}

/// Ordinary provider calls use explicit packets scanned as decoded text, not escaped JSON.
/// Advisory XL analysis separately admits opted-in full documents through path and text checks.
pub struct SafePacket(Value);
impl SafePacket {
    pub fn new(value: Value) -> Result<Self> {
        ensure!(
            serde_json::to_vec(&value)?.len() <= 56 * 1024,
            "sanitized packet too large"
        );
        visit_text(&value, &check_text)?;
        Ok(Self(value))
    }
    pub fn body(&self) -> &Value {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn patterns_reject_secrets_and_sensitive_paths_without_echo() {
        let marker = ["api", "_key=synthetic-value"].concat();
        let err = check_text(&marker).unwrap_err().to_string();
        assert!(!err.contains(&marker));
        assert!(check_path("a/.env.local").is_err());
        assert!(check_path("relative/review.md").is_ok());
        assert!(SafePacket::new(serde_json::json!({"file":{"excerpt":marker}})).is_err());
    }

    #[test]
    fn source_files_are_not_configuration_stores() {
        assert!(check_path("src/config.rs").is_ok());
        assert!(check_path("src/auth.rs").is_ok());
        assert!(check_path("crates/app/src/accounts.py").is_ok());
        assert!(check_path("tests/siwc_auth.rs").is_ok());
        // Content detection is unchanged: secret-shaped text is still refused.
        let marker = ["api", "_key=synthetic-value"].concat();
        assert!(check_text(&marker).is_err());
        // A sensitive word in the name still fails closed, source or not.
        assert!(check_path("src/secrets.rs").is_err());
        assert!(check_path("src/token_store.py").is_err());
    }

    #[test]
    fn sensitive_configuration_paths_fail_closed() {
        assert!(check_path("config").is_err());
        assert!(check_path("config/credentials.json").is_err());
        assert!(check_path("auth").is_err());
        assert!(check_path("accounts").is_err());
        assert!(check_path("config.toml").is_err());
        assert!(check_path("a/.env.local").is_err());
        assert!(check_path("keys/id_rsa").is_err());
        assert!(check_path("certs/server.pem").is_err());
    }
}
