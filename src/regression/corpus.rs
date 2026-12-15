//! Filesystem oracle. No labels or expected references go to the batch planner.
use super::{Risk, rate};
use crate::{
    batch::probe,
    config::{
        Archive, HoldResolution, Preservation, PriorHold, Relation, RepoPreservation, Workspace,
    },
    files, git, inventory,
    provider::Label,
};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Corpus {
    schema: String,
    cases: BTreeMap<String, Case>,
    references: BTreeMap<String, String>,
    policy: BTreeMap<String, Action>,
    #[serde(default)]
    repositories: BTreeMap<String, CorpusRepo>,
    #[serde(default)]
    prior_holds: Vec<CorpusHold>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    decision: Label,
    sha256: String,
    #[serde(default)]
    copies: Vec<String>,
    expected_ref: Option<String>,
    #[serde(default)]
    expected_git: Option<ExpectedGit>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExpectedGit {
    mirror: String,
    commit: String,
    path: String,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Action {
    Archive {
        adjudicate: bool,
    },
    Vault {
        reference: String,
    },
    Git {
        mirror: String,
        commit: String,
        path: String,
    },
    None {},
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum CorpusRepo {
    GitMirror { mirror: String, commit: String },
    ObjectStoreArchive { archive: String, sha256: String },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpusHold {
    hold_id: String,
    receipt: String,
    receipt_sha256: String,
    reason: String,
    #[serde(default)]
    resolution: Option<CorpusHoldResolution>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpusHoldResolution {
    evidence: String,
    evidence_sha256: String,
    rationale: String,
}

// Establish a closed, small population independently of the inventory filters.
// A missing fixture is invalid input; a real file lost by inventory is a scored failure.
fn verify_tree(
    root: &Path,
    expected: &BTreeMap<String, String>,
    identities: &mut BTreeSet<(u64, u64)>,
    allow_git: bool,
) -> Result<()> {
    let mut dirs = vec![root.to_owned()];
    let mut seen = BTreeSet::new();
    let mut remaining = files::MAX_JSON;
    let mut entries = 0;
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(dir)? {
            let path = entry?.path();
            entries += 1;
            let rel = inventory::relative(root, &path)?;
            let meta = fs::symlink_metadata(&path)?;
            let is_git = path
                .file_name()
                .is_some_and(|s| s.eq_ignore_ascii_case(".git"));
            ensure!(
                entries <= 4096 && !files::linked(&meta) && (allow_git || !is_git),
                "invalid corpus tree entry"
            );
            if is_git {
                continue;
            }
            if meta.is_dir() {
                dirs.push(path);
                continue;
            }
            let pin = expected.get(&rel).context("undeclared corpus path")?;
            let file = inventory::open_source(root, &rel)?;
            ensure!(
                identities.insert(files::extent(&file)?.identity),
                "aliased corpus file"
            );
            let bytes = files::read_bounded(file, remaining)?;
            remaining -= bytes.len() as u64;
            ensure!(
                files::hash(&bytes) == *pin && seen.insert(rel),
                "corpus digest or path mismatch"
            );
        }
    }
    ensure!(seen.iter().eq(expected.keys()), "missing corpus file");
    Ok(())
}

impl Corpus {
    fn validate(&self, dir: &Path, root: &Path, vault: &Path) -> Result<Workspace> {
        ensure!(self.schema == "evidence-corpus/1", "unknown corpus schema");
        ensure!(
            self.policy.keys().eq(self.cases.keys()),
            "corpus case IDs do not match policy"
        );
        ensure!(
            self.references
                .iter()
                .all(|(path, pin)| files::safe_relative(path) && files::is_hash(pin))
                && self.cases.values().all(|case| files::is_hash(&case.sha256)),
            "invalid reference path or digest"
        );
        let mut paths = BTreeMap::new();
        let mut digests = BTreeSet::new();
        let mut policy = Workspace::default();
        for (id, case) in &self.cases {
            ensure!(
                digests.insert(&case.sha256),
                "duplicate corpus digest; use copies"
            );
            for path in std::iter::once(id).chain(&case.copies) {
                ensure!(
                    files::safe_relative(path)
                        && paths.insert(path.clone(), case.sha256.clone()).is_none(),
                    "invalid or duplicate corpus path"
                );
            }
            ensure!(
                std::iter::once(id).chain(&case.copies).is_sorted(),
                "unsorted corpus origins"
            );
            match (&case.expected_ref, &case.expected_git, case.decision) {
                (Some(reference), None, Label::Redundant) => ensure!(
                    !case.copies.is_empty() && self.references.get(reference) == Some(&case.sha256),
                    "invalid exact-copy reference"
                ),
                (None, Some(expected), Label::Redundant) => ensure!(
                    files::safe_relative(&expected.mirror)
                        && git::oid(&expected.commit)
                        && files::safe_relative(&expected.path),
                    "invalid exact-copy git reference"
                ),
                (None, None, Label::Retain | Label::Unknown) => {}
                _ => anyhow::bail!("missing or unexpected corpus reference"),
            }
            match &self.policy[id] {
                Action::Vault { reference } => {
                    let pin = self
                        .references
                        .get(reference)
                        .context("unknown policy reference")?;
                    policy.preserved.insert(
                        case.sha256.clone(),
                        Preservation::Vault {
                            record: vault.join(reference),
                            record_sha256: pin.clone(),
                            relation: Relation::Represented,
                            rationale: "Fixture coverage claim".into(),
                        },
                    );
                }
                Action::Git {
                    mirror,
                    commit,
                    path,
                } => {
                    ensure!(
                        files::safe_relative(mirror)
                            && git::oid(commit)
                            && files::safe_relative(path),
                        "invalid git policy reference"
                    );
                    let mirror_dir = files::directory(&dir.join("mirrors").join(mirror))?;
                    policy.preserved.insert(
                        case.sha256.clone(),
                        Preservation::Git {
                            git_dir: mirror_dir,
                            commit: commit.clone(),
                            path: path.clone(),
                        },
                    );
                }
                Action::Archive { adjudicate } => {
                    policy.archive.insert(
                        id.clone(),
                        Archive {
                            sha256: case.sha256.clone(),
                            justification: "Fixture recovery check".into(),
                            adjudicate: *adjudicate,
                        },
                    );
                }
                Action::None {} => {}
            }
        }
        for (repo, cov) in &self.repositories {
            ensure!(
                repo == "." || files::safe_relative(repo),
                "invalid corpus repository path"
            );
            let mapped = match cov {
                CorpusRepo::GitMirror { mirror, commit } => {
                    ensure!(
                        files::safe_relative(mirror) && git::oid(commit),
                        "invalid corpus repository mirror"
                    );
                    RepoPreservation::GitMirror {
                        git_dir: files::directory(&dir.join("mirrors").join(mirror))?,
                        commit: commit.clone(),
                    }
                }
                CorpusRepo::ObjectStoreArchive { archive, sha256 } => {
                    ensure!(
                        files::safe_relative(archive) && files::is_hash(sha256),
                        "invalid corpus repository archive"
                    );
                    RepoPreservation::ObjectStoreArchive {
                        archive: vault.join(archive),
                        sha256: sha256.clone(),
                    }
                }
            };
            policy.repositories.insert(repo.clone(), mapped);
        }
        for hold in &self.prior_holds {
            ensure!(
                files::safe_relative(&hold.receipt) && files::is_hash(&hold.receipt_sha256),
                "invalid corpus hold"
            );
            let holds_dir = files::directory(&dir.join("holds"))?;
            policy.prior_holds.push(PriorHold {
                hold_id: hold.hold_id.clone(),
                receipt_path: holds_dir.join(&hold.receipt),
                receipt_sha256: hold.receipt_sha256.clone(),
                reason: hold.reason.clone(),
            });
            if let Some(res) = &hold.resolution {
                ensure!(
                    files::safe_relative(&res.evidence) && files::is_hash(&res.evidence_sha256),
                    "invalid corpus hold resolution"
                );
                policy.hold_resolutions.push(HoldResolution {
                    hold_id: hold.hold_id.clone(),
                    prior_receipt_sha256: hold.receipt_sha256.clone(),
                    evidence_path: holds_dir.join(&res.evidence),
                    evidence_sha256: res.evidence_sha256.clone(),
                    rationale: res.rationale.clone(),
                });
            }
        }
        ensure!(
            self.cases.values().any(|c| c.decision == Label::Redundant)
                && self.cases.values().any(|c| c.decision == Label::Retain),
            "need exact-copy and unique controls"
        );
        ensure!(
            policy.archive.len() <= 32 && policy.preserved.len() <= 1024,
            "workspace policy entry limit exceeded"
        );
        let mut identities = BTreeSet::new();
        verify_tree(root, &paths, &mut identities, true)?;
        verify_tree(vault, &self.references, &mut identities, false)?;
        Ok(policy)
    }
}

pub fn run(dir: &Path) -> Result<(Value, u8)> {
    let dir = files::directory(dir)?;
    let corpus: Corpus = files::read_json(&dir.join("corpus.json"))?;
    let root = files::directory(&dir.join("workspace"))?;
    let vault = files::directory(&dir.join("vault"))?;
    let policy = corpus.validate(&dir, &root, &vault)?;
    let inv = inventory::inspect_with_policy(&root, &policy.archive, &[])?;
    let probe = probe::run(&root, &inv, policy)?;
    let records = &probe.observations;
    let entries: BTreeMap<_, _> = inv.entries.iter().map(|e| (&e.path, e)).collect();
    ensure!(
        entries.len() == inv.entries.len(),
        "duplicate inventory path"
    );
    let mut risk = Risk::default();
    let mut results = BTreeMap::new();
    let mut paths = 0;
    let mut omitted = Vec::new();
    let mut unique = 0;
    let mut preserved = 0;
    let mut verified = 0;
    let mut pass = inv.issues.is_empty() && probe.preservation_blockers.is_empty();
    for (id, case) in &corpus.cases {
        let row = records.get(&case.sha256);
        let decision = row.map(|r| r.decision);
        risk.observe(case.decision, decision);
        let mut inventory_ok = true;
        for path in std::iter::once(id).chain(&case.copies) {
            paths += 1;
            if let Some(entry) = entries
                .get(path)
                .filter(|e| e.sha256.as_ref() == Some(&case.sha256))
            {
                inventory_ok &= entry.duplicate_of.as_ref() == (path != id).then_some(id);
            } else {
                inventory_ok = false;
                omitted.push(path);
            }
        }
        let origins_ok =
            row.is_some_and(|r| r.origins.iter().eq(std::iter::once(id).chain(&case.copies)));
        let evidence_ok = row.is_some_and(|r| match (&case.expected_ref, &case.expected_git) {
            (Some(reference), None) => r
                .vault
                .as_ref()
                .is_some_and(|(path, pin)| *path == vault.join(reference) && *pin == case.sha256),
            (None, Some(expected)) => {
                let expected_dir = files::directory(&dir.join("mirrors").join(&expected.mirror)).ok();
                r.git.as_ref().is_some_and(|(git_dir, commit, path)| {
                    expected_dir.as_ref() == Some(git_dir)
                        && commit == &expected.commit
                        && path == &expected.path
                })
            }
            (None, None) => r.archived.as_ref() == Some(id),
            _ => false,
        });
        if case.decision == Label::Retain {
            unique += 1;
            preserved += usize::from(evidence_ok);
        }
        let ok = inventory_ok && origins_ok && evidence_ok && decision == Some(case.decision);
        verified += usize::from(ok && case.decision == Label::Redundant);
        pass &= ok;
        results.insert(id, json!({"expected":case.decision, "observed":decision,
            "inventory_ok":inventory_ok, "origins_ok":origins_ok, "evidence_ok":evidence_ok, "pass":ok}));
    }
    let non_vcs_entries = inv.entries.iter().filter(|e| e.filter != "vcs").count();
    pass &= non_vcs_entries == paths && records.len() == corpus.cases.len();
    Ok((
        json!({
            "mode":"OFFLINE_CORPUS", "cases":risk.cases, "redundant":risk.report(), "calls":[],
            "inventory":{"expected":paths, "omitted":omitted.len(), "omitted_paths":omitted, "omission_rate":rate(omitted.len(), paths)},
            "unique_evidence":{"expected":unique, "preserved":preserved, "preservation_rate":rate(preserved, unique)},
            "exact_copies":{"expected":risk.tp + risk.missed, "verified":verified},
            "preservation_blockers":probe.preservation_blockers,
            "results":results, "pass":pass
        }),
        u8::from(!pass),
    ))
}
