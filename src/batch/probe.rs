//! Run the offline plan and verify its actual ZIP bytes without publishing a package.
use super::{Coverage, Plan, Workspace, archive, record_candidate, verified_member};
use crate::{inventory::Inventory, provider::Label};
use anyhow::{Context, Result, ensure};
use std::{
    collections::BTreeMap,
    io::Cursor,
    path::{Path, PathBuf},
};

pub(crate) struct Observation {
    pub decision: Label,
    pub origins: Vec<String>,
    pub archived: Option<String>,
    pub vault: Option<(PathBuf, String)>,
    pub git: Option<(PathBuf, String, String)>,
}

pub(crate) struct ProbeResult {
    pub observations: BTreeMap<String, Observation>,
    pub preservation_blockers: Vec<String>,
}

pub(crate) fn run(root: &Path, inv: &Inventory, mut policy: Workspace) -> Result<ProbeResult> {
    // A filtered pin would abort Plan::new before the scorer could count losses.
    // Project only actionable pins; the oracle still scores every original path.
    let mut eligible = BTreeMap::new();
    for entry in &inv.entries {
        if record_candidate(entry, &policy)
            && let Some(sha) = &entry.sha256
        {
            eligible.insert(&entry.path, sha);
        }
    }
    policy.archive.retain(|path, _| eligible.contains_key(path));
    policy
        .preserved
        .retain(|sha, _| eligible.values().any(|s| *s == sha));
    let mut plan = Plan::new(inv, &policy, &BTreeMap::new(), &BTreeMap::new(), root, None)?;
    let mut zip = archive(&mut plan, &policy, root)?
        .map(|bytes| zip::ZipArchive::new(Cursor::new(bytes)))
        .transpose()?;
    let preservation_blockers = plan
        .issues
        .iter()
        .filter(|issue| {
            [
                "UNCOVERED_VCS_REPOSITORY",
                "UNREACHABLE_PRESERVED_OBJECT",
                "PRESERVED_OBJECT_MISSING",
                "MIRROR_NOT_TRAVERSABLE",
                "UNRESOLVED_PRESERVATION_HOLD",
            ]
            .iter()
            .any(|code| issue.contains(code))
        })
        .cloned()
        .collect();
    let mut observations = BTreeMap::new();
    for row in plan.records {
        let Some(sha) = row.sha256 else { continue };
        if let Some(path) = &row.exact_archive {
            verified_member(
                zip.as_mut().context("missing archive")?,
                path,
                row.logical_bytes,
                &sha,
            )?;
        }
        let vault = match &row.coverage {
            Some(Coverage::Vault {
                record,
                record_sha256,
                ..
            }) if plan.verified_pins.contains(&sha) => Some((record.clone(), record_sha256.clone())),
            _ => None,
        };
        let git = match &row.coverage {
            Some(Coverage::Git {
                git_dir,
                commit,
                path,
                ..
            }) if plan.verified_pins.contains(&sha) => {
                Some((git_dir.clone(), commit.clone(), path.clone()))
            }
            _ => None,
        };
        let observation = Observation {
            decision: row.decision,
            origins: row.origins.into_iter().map(|o| o.path).collect(),
            archived: row.exact_archive,
            vault,
            git,
        };
        ensure!(
            observations.insert(sha, observation).is_none(),
            "duplicate batch record"
        );
    }
    Ok(ProbeResult {
        observations,
        preservation_blockers,
    })
}
