use crate::files;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

#[derive(Debug, Deserialize, Serialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub decision: Decision,
    pub generation: Generation,
    pub analysis: Option<Analysis>,
    pub limits: Limits,
    pub workspaces: BTreeMap<String, Workspace>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Analysis {
    pub generation: Generation,
    pub max_input_bytes: usize,
    pub max_output_tokens: u32,
    pub timeout_seconds: u64,
    /// Experimental: append a budget-planning directive to the analysis prompt.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub budget_guidance: bool,
}
impl Default for Analysis {
    fn default() -> Self {
        Self {
            generation: Generation::default(),
            max_input_bytes: 12 * 1024 * 1024,
            max_output_tokens: 8192,
            timeout_seconds: 600,
            budget_guidance: false,
        }
    }
}
impl Analysis {
    fn validate(&self) -> Result<()> {
        ensure!(
            (1024 * 1024..=16 * 1024 * 1024).contains(&self.max_input_bytes)
                && (256..=4_000_000).contains(&self.max_output_tokens)
                && (30..=3600).contains(&self.timeout_seconds),
            "analysis limits outside supported bounds"
        );
        Ok(())
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "backend", rename_all = "snake_case", deny_unknown_fields)]
pub enum Decision {
    Openrouter {
        #[serde(default = "decision_model")]
        model: String,
        #[serde(default)]
        legacy_contract: bool,
    },
    Subq {
        #[serde(default = "snap_model")]
        model: String,
        max_call_microusd: u64,
    },
    Compatible {
        base_url: String,
        model: String,
        #[serde(default)]
        key_env: Option<String>,
        #[serde(default)]
        max_call_microusd: u64,
        #[serde(default)]
        max_output_tokens: Option<u32>,
        #[serde(default)]
        temperature: Option<f32>,
        #[serde(default)]
        reasoning_effort: Option<String>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        acknowledge_plaintext_loopback_key: bool,
    },
}
fn snap_model() -> String {
    "subq-snap-1.3".into()
}
fn decision_model() -> String {
    "perplexity/pplx-decider-v1.3:free".into()
}
impl Decision {
    pub fn legacy_contract(&self) -> bool {
        matches!(
            self,
            Self::Openrouter {
                legacy_contract: true,
                ..
            }
        )
    }
}
impl Default for Decision {
    fn default() -> Self {
        Self::Openrouter {
            model: decision_model(),
            legacy_contract: false,
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "backend", rename_all = "snake_case", deny_unknown_fields)]
pub enum Generation {
    Openrouter {
        #[serde(default = "generation_model")]
        model: String,
        #[serde(default)]
        minimum_reasoning: bool,
        #[serde(default)]
        max_call_microusd: u64,
    },
    Compatible {
        base_url: String,
        model: String,
        #[serde(default)]
        key_env: Option<String>,
        #[serde(default)]
        max_call_microusd: u64,
        #[serde(default)]
        max_output_tokens: Option<u32>,
        #[serde(default)]
        reasoning_effort: Option<String>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        acknowledge_plaintext_loopback_key: bool,
    },
}
fn generation_model() -> String {
    "nvidia/nemotron-3.5-lightning:free".into()
}
impl Default for Generation {
    fn default() -> Self {
        Self::Openrouter {
            model: generation_model(),
            minimum_reasoning: false,
            max_call_microusd: 0,
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    pub max_calls: u32,
    pub max_spend_microusd: u64,
    pub rate_retries: u8,
    pub timeout_seconds: u64,
    pub batch_items: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            max_calls: 16,
            max_spend_microusd: 0,
            rate_retries: 1,
            timeout_seconds: 45,
            batch_items: 12,
        }
    }
}
impl Limits {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            (1..=256).contains(&self.max_calls)
                && self.max_spend_microusd <= 10_000_000
                && self.rate_retries <= 3
                && (1..=90).contains(&self.timeout_seconds)
                && (1..=32).contains(&self.batch_items),
            "limits outside supported bounds"
        );
        Ok(())
    }
}

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Workspace {
    pub share: BTreeMap<String, Share>,
    pub archive: BTreeMap<String, Archive>,
    pub preserved: BTreeMap<String, Preservation>,
    pub reviewed: BTreeMap<String, Review>,
    pub historical_gaps: Vec<String>,
    pub operational_blockers: Vec<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub operational_dependencies_reviewed: bool,
    #[serde(skip_serializing_if = "ReferenceAuthorities::is_empty")]
    pub reference_authorities: ReferenceAuthorities,
    pub reported_findings: Vec<String>,
    pub review_sized: bool,
    pub acknowledge_filters: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub acknowledge_no_reference_authorities: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub acknowledge_no_prior_holds: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub profiles: Vec<Ecosystem>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub analysis_include: Vec<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub repositories: BTreeMap<String, RepoPreservation>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub prior_holds: Vec<PriorHold>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub hold_resolutions: Vec<HoldResolution>,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Ecosystem {
    Rust,
    C,
    Cpp,
    Python,
    Javascript,
    Typescript,
    Go,
}

impl Ecosystem {
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value.to_ascii_lowercase().as_str() {
            "rust" => Self::Rust,
            "c" => Self::C,
            "cpp" => Self::Cpp,
            "python" => Self::Python,
            "javascript" => Self::Javascript,
            "typescript" => Self::Typescript,
            "go" => Self::Go,
            _ => return None,
        })
    }
}
#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct ReferenceAuthorities {
    pub directories: Vec<PathBuf>,
    pub files: Vec<PathBuf>,
    pub relocations: BTreeMap<String, Relocation>,
}

impl ReferenceAuthorities {
    pub fn is_empty(&self) -> bool {
        self.directories.is_empty() && self.files.is_empty() && self.relocations.is_empty()
    }

    fn validate(&self) -> Result<()> {
        ensure!(
            self.directories.len() + self.files.len() <= 32 && self.relocations.len() <= 32,
            "reference authority declaration limit exceeded"
        );
        ensure!(
            self.directories
                .iter()
                .chain(&self.files)
                .all(|p| p.is_absolute()),
            "reference authorities must be absolute paths"
        );
        for (source, pin) in &self.relocations {
            ensure!(
                files::safe_relative(source)
                    && files::is_hash(&pin.sha256)
                    && pin.path.is_absolute()
                    && pin.persistent_root.is_absolute(),
                "invalid persistent relocation pin"
            );
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Relocation {
    pub path: PathBuf,
    pub persistent_root: PathBuf,
    pub sha256: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Share {
    pub sha256: String,
    #[serde(default)]
    pub excerpt: Option<String>,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Archive {
    pub sha256: String,
    pub justification: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub adjudicate: bool,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Preservation {
    Vault {
        record: PathBuf,
        record_sha256: String,
        relation: Relation,
        rationale: String,
    },
    Git {
        git_dir: PathBuf,
        commit: String,
        path: String,
    },
}
#[derive(Debug, Copy, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Relation {
    Represented,
    Superseded,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Review {
    Distilled { finding: String },
    Immaterial { rationale: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RepoPreservation {
    GitMirror { git_dir: PathBuf, commit: String },
    ObjectStoreArchive { archive: PathBuf, sha256: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PriorHold {
    pub hold_id: String,
    pub receipt_path: PathBuf,
    pub receipt_sha256: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HoldResolution {
    pub hold_id: String,
    pub prior_receipt_sha256: String,
    pub evidence_path: PathBuf,
    pub evidence_sha256: String,
    pub rationale: String,
}

impl Config {
    pub fn load(file: &Path) -> Result<Self> {
        let c: Self = files::read_json_bounded(file, files::MAX_ARTIFACT_JSON)
            .with_context(|| format!("invalid config {}", file.display()))?;
        c.limits.validate()?;
        if let Some(analysis) = &c.analysis {
            analysis.validate()?;
        }
        ensure!(c.workspaces.len() <= 64, "workspace config limit exceeded");
        for (id, work) in &c.workspaces {
            ensure!(files::is_hash(id), "invalid workspace ID in config");
            work.validate()?;
        }
        Ok(c)
    }
    pub fn hash(&self) -> Result<String> {
        Ok(files::hash(&serde_json::to_vec(self)?))
    }
}

impl Workspace {
    fn validate(&self) -> Result<()> {
        ensure!(self.profiles.len() <= 16, "ecosystem profile limit exceeded");
        ensure!(
            self.analysis_include.len() <= 4096
                && self.analysis_include.iter().all(|p| files::safe_relative(p))
                && {
                    let unique = self.analysis_include.iter().collect::<std::collections::BTreeSet<_>>();
                    unique.len() == self.analysis_include.len()
                },
            "invalid analysis inclusion list"
        );
        self.reference_authorities.validate()?;
        ensure!(
            self.share.len() <= 1024
                && self.archive.len() <= 32
                && self.preserved.len() <= files::MAX_RECORDS,
            "workspace policy entry limit exceeded"
        );
        ensure!(
            self.reviewed.len() <= files::MAX_RECORDS,
            "reviewed entry limit exceeded"
        );
        for (sha, review) in &self.reviewed {
            ensure!(
                files::is_hash(sha) && !self.preserved.contains_key(sha),
                "invalid or overlapping reviewed pin"
            );
            let reviewed_text = match review {
                Review::Distilled { finding } => finding,
                Review::Immaterial { rationale } => rationale,
            };
            text(reviewed_text, 768)?;
        }
        for (path, s) in &self.share {
            ensure!(
                files::safe_relative(path) && files::is_hash(&s.sha256),
                "invalid share allowlist entry"
            );
            if let Some(excerpt) = &s.excerpt {
                text(excerpt, 512)?;
            }
        }
        for (path, s) in &self.archive {
            ensure!(
                files::safe_relative(path) && files::is_hash(&s.sha256),
                "invalid archive selection"
            );
            text(&s.justification, 512)?;
            ensure!(
                !self.reviewed.contains_key(&s.sha256)
                    && !matches!(self.preserved.get(&s.sha256),
                        Some(Preservation::Vault { record_sha256, .. }) if record_sha256 != &s.sha256),
                "choose exact archival or documentary disposition for a source, not both"
            );
        }
        for (sha, preserved) in &self.preserved {
            ensure!(files::is_hash(sha), "invalid preservation source SHA-256");
            match preserved {
                Preservation::Vault {
                    record,
                    record_sha256,
                    rationale,
                    ..
                } => {
                    ensure!(
                        record.is_absolute() && files::is_hash(record_sha256),
                        "invalid vault record pin"
                    );
                    text(rationale, 512)?;
                }
                Preservation::Git {
                    git_dir,
                    commit,
                    path,
                } => {
                    ensure!(
                        git_dir.is_absolute()
                            && crate::git::oid(commit)
                            && files::safe_relative(path),
                        "invalid independent Git pin"
                    );
                }
            }
        }
        for lines in [
            &self.historical_gaps,
            &self.operational_blockers,
            &self.reported_findings,
        ] {
            ensure!(lines.len() <= 32, "workspace note limit exceeded");
            for line in lines {
                text(line, 768)?;
            }
        }
        ensure!(
            self.repositories.len() <= 64,
            "repository preservation limit exceeded"
        );
        for (repo, cov) in &self.repositories {
            ensure!(
                repo == "." || files::safe_relative(repo),
                "invalid repository path"
            );
            match cov {
                RepoPreservation::GitMirror { git_dir, commit } => {
                    ensure!(
                        git_dir.is_absolute() && crate::git::oid(commit),
                        "invalid repository mirror pin"
                    );
                }
                RepoPreservation::ObjectStoreArchive { archive, sha256 } => {
                    ensure!(
                        archive.is_absolute() && files::is_hash(sha256),
                        "invalid repository object-store archive pin"
                    );
                }
            }
        }
        ensure!(
            self.prior_holds.len() <= 32 && self.hold_resolutions.len() <= 32,
            "preservation hold limit exceeded"
        );
        let mut hold_ids = std::collections::BTreeSet::new();
        for hold in &self.prior_holds {
            text(&hold.hold_id, 128)?;
            ensure!(hold_ids.insert(&hold.hold_id), "duplicate prior hold ID");
            ensure!(
                hold.receipt_path.is_absolute() && files::is_hash(&hold.receipt_sha256),
                "invalid prior hold receipt pin"
            );
            text(&hold.reason, 512)?;
        }
        let mut resolved_ids = std::collections::BTreeSet::new();
        for res in &self.hold_resolutions {
            text(&res.hold_id, 128)?;
            ensure!(
                resolved_ids.insert(&res.hold_id),
                "duplicate hold resolution ID"
            );
            ensure!(
                files::is_hash(&res.prior_receipt_sha256)
                    && res.evidence_path.is_absolute()
                    && files::is_hash(&res.evidence_sha256),
                "invalid hold resolution pin"
            );
            text(&res.rationale, 512)?;
            ensure!(
                hold_ids.contains(&res.hold_id),
                "hold resolution references undeclared hold"
            );
        }
        Ok(())
    }
}

pub fn text(s: &str, max: usize) -> Result<()> {
    ensure!(
        !s.trim().is_empty() && s.len() <= max && !s.chars().any(char::is_control),
        "invalid bounded single-line text"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn delta_defaults_preserve_historical_config_hashes() {
        let route =
            json!({"backend":"compatible","base_url":"http://127.0.0.1:8010/v1","model":"fixture"});
        let mut input = json!({"decision":route,"generation":route});
        let hash = |input| {
            serde_json::from_value::<Config>(input)
                .unwrap()
                .hash()
                .unwrap()
        };
        // Golden Config::hash values for the pre-field schema at 770084f.
        assert_eq!(
            hash(input.clone()),
            "64755ccda2ef5edb54a0647e07f1b9c728d2807ec93e0849aac5cce455df20cf"
        );
        input["analysis"] = json!({"generation":route});
        let historical = "67a8fe8c146cc0f376a4f802f15e5beb09372c0f7ff3f1af193cbd2c9f90a090";
        assert_eq!(hash(input.clone()), historical);
        for (parent, field) in [
            ("/decision", "acknowledge_plaintext_loopback_key"),
            ("/generation", "acknowledge_plaintext_loopback_key"),
            ("/analysis/generation", "acknowledge_plaintext_loopback_key"),
            ("/analysis", "budget_guidance"),
        ] {
            let mut explicit = input.clone();
            explicit.pointer_mut(parent).unwrap()[field] = json!(false);
            assert_eq!(hash(explicit.clone()), historical, "{parent}/{field}");
            explicit.pointer_mut(parent).unwrap()[field] = json!(true);
            assert_ne!(hash(explicit), historical, "{parent}/{field}");
        }
    }

    #[test]
    fn default_workspace_fields_do_not_churn_the_config_hash() {
        let id = "0".repeat(64);
        let plain: Config =
            serde_json::from_value(json!({"workspaces":{(id.clone()):{}}})).unwrap();
        let value = serde_json::to_value(&plain).unwrap();
        assert!(
            value["workspaces"][&id]
                .get("acknowledge_no_reference_authorities")
                .is_none()
        );
        assert!(
            value["workspaces"][&id]
                .get("acknowledge_no_prior_holds")
                .is_none()
        );
        assert!(value["workspaces"][&id].get("profiles").is_none());
        assert!(value["workspaces"][&id].get("repositories").is_none());
        assert!(value["workspaces"][&id].get("prior_holds").is_none());
        assert!(value["workspaces"][&id].get("hold_resolutions").is_none());

        let set: Config = serde_json::from_value(json!({"workspaces":{(id.clone()):{
            "acknowledge_no_reference_authorities":true,"acknowledge_no_prior_holds":true,"profiles":["python"]
        }}}))
        .unwrap();
        let value = serde_json::to_value(&set).unwrap();
        assert_eq!(
            value["workspaces"][&id]["acknowledge_no_reference_authorities"],
            true
        );
        assert_eq!(
            value["workspaces"][&id]["acknowledge_no_prior_holds"],
            true
        );
        assert_eq!(value["workspaces"][&id]["profiles"][0], "python");
        assert_ne!(plain.hash().unwrap(), set.hash().unwrap());
    }

    #[test]
    fn workspace_policy_accepts_a_whole_large_workspace_but_stays_bounded() {
        let mut workspace = Workspace::default();
        for i in 0..files::MAX_RECORDS {
            workspace.preserved.insert(
                format!("{i:064x}"),
                Preservation::Git {
                    git_dir: PathBuf::from("C:/mirror.git"),
                    commit: "a".repeat(40),
                    path: format!("dir/file-{i}.txt"),
                },
            );
        }
        workspace.validate().unwrap();
        workspace.preserved.insert(
            format!("{:064x}", files::MAX_RECORDS),
            Preservation::Git {
                git_dir: PathBuf::from("C:/mirror.git"),
                commit: "a".repeat(40),
                path: "one-too-many.txt".into(),
            },
        );
        assert!(
            workspace
                .validate()
                .unwrap_err()
                .to_string()
                .contains("entry limit")
        );
    }
}
