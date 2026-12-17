//! Reads completed packages without the source tree, provider, or session state.
use super::*;
use std::{
    fs::{File, OpenOptions},
    io,
    time::{SystemTime, UNIX_EPOCH},
};

fn receipt(out: &Path, id: &str, expected: Option<&str>) -> Result<Receipt> {
    ensure!(files::is_hash(id), "invalid workspace ID");
    let receipts_dir = out.join(".receipts");
    ensure!(
        !files::missing(&receipts_dir)?,
        "MISSING_COMPLETION_RECEIPT: completion receipt directory .receipts is missing; retain completion receipts as durable recovery evidence or use recover manifest-* with a pinned MANIFEST.json"
    );
    let dir = files::directory(&receipts_dir)?;
    let path = dir.join(format!("{id}.json"));
    ensure!(
        !files::missing(&path)?,
        "MISSING_COMPLETION_RECEIPT: completion receipt .receipts/{id}.json is missing; retain completion receipts as durable recovery evidence or use recover manifest-* with a pinned MANIFEST.json"
    );
    let raw = files::read_bounded(files::file(&path)?, files::MAX_ARTIFACT_JSON)?;
    if let Some(expected) = expected {
        ensure!(
            files::is_hash(expected) && files::hash(&raw) == expected,
            "completion receipt digest mismatch"
        );
    }
    let r: Receipt = files::parse_json(&raw)?;
    ensure!(
        r.id == id && files::is_hash(&r.snapshot),
        "completion receipt binding mismatch"
    );
    Ok(r)
}

struct Reader<'a> {
    out: &'a Path,
    retiring: Option<&'a Path>,
    restoring: Option<&'a Path>,
    // Keep at most one bounded ZIP in memory. Batch references point directly
    // to a ZIP; they never follow chains of other references.
    zip: Option<(String, zip::ZipArchive<Cursor<Vec<u8>>>)>,
    mirrors: BTreeMap<(PathBuf, String), git::Tree>,
}

impl<'a> Reader<'a> {
    fn new(out: &'a Path) -> Self {
        Self {
            out,
            retiring: None,
            restoring: None,
            zip: None,
            mirrors: BTreeMap::new(),
        }
    }

    fn member(
        &mut self,
        workspace: &str,
        own: Option<&Receipt>,
        path: &str,
        len: u64,
        sha: &str,
    ) -> Result<Vec<u8>> {
        if self.zip.as_ref().is_none_or(|(id, _)| id != workspace) {
            let other;
            let r = if let Some(r) = own {
                r
            } else {
                other = receipt(self.out, workspace, None)?;
                &other
            };
            let dest = files::directory(&self.out.join(workspace))?;
            let archive = r.artifacts.get(ZIP).context("missing canonical archive")?;
            let bytes = read_verified(&dest, archive, ZIP, MAX_ARCHIVE + 64 * 1024)
                .context("canonical archive could not be verified")?;
            self.zip = Some((
                workspace.to_owned(),
                zip::ZipArchive::new(Cursor::new(bytes))?,
            ));
        }
        verified_member(&mut self.zip.as_mut().unwrap().1, path, len, sha)
    }

    fn copy_exact(&mut self, own: &Receipt, item: &Record, to: &mut dyn Write) -> Result<()> {
        let sha = item
            .sha256
            .as_deref()
            .filter(|s| files::is_hash(s))
            .context("missing source digest")?;
        let len = item.logical_bytes;
        if let Some(path) = &item.exact_archive {
            ensure!(
                item.coverage.is_none() && item.origins.iter().any(|o| o.path == *path),
                "invalid own archive reference"
            );
            to.write_all(&self.member(&own.id, Some(own), path, len, sha)?)?;
            return Ok(());
        }
        match &item.coverage {
            Some(Coverage::BatchArchive { workspace, path }) => {
                ensure!(workspace != &own.id, "invalid canonical workspace");
                to.write_all(&self.member(workspace, None, path, len, sha)?)?;
            }
            Some(Coverage::Git {
                git_dir,
                commit,
                path,
                blob,
            }) => {
                ensure!(
                    git_dir.is_absolute() && git::oid(commit) && files::safe_relative(path),
                    "invalid independent Git reference"
                );
                let dir = files::directory(git_dir)?;
                self.check_reference(&dir, &dir)?;
                let key = (dir.clone(), commit.clone());
                if !self.mirrors.contains_key(&key) {
                    git::standalone(&dir)?;
                    self.mirrors.insert(key.clone(), git::tree(&dir, commit)?);
                }
                ensure!(
                    self.mirrors[&key].blobs.get(path) == Some(blob),
                    "independent Git tree binding mismatch"
                );
                if let Err(err) = git::copy_verified_blob(&dir, blob, len, sha, to) {
                    if !git::object_exists(&dir, blob).unwrap_or(false) {
                        anyhow::bail!(
                            "PRESERVED_OBJECT_MISSING: Git object {blob} is missing from mirror"
                        );
                    }
                    return Err(err);
                }
            }
            Some(Coverage::Vault {
                record,
                record_sha256,
                ..
            }) => {
                ensure!(
                    record_sha256 == sha,
                    "documentary reference is not exact preservation"
                );
                ensure!(
                    record.is_absolute() && len <= 4 * 1024 * 1024,
                    "invalid canonical file reference"
                );
                let parent =
                    files::directory(record.parent().context("missing canonical parent")?)?;
                let path = parent.join(record.file_name().context("missing canonical filename")?);
                self.check_reference(&path, &parent)?;
                let bytes = files::read_bounded(files::file(&path)?, len)?;
                ensure!(
                    bytes.len() as u64 == len && files::hash(&bytes) == sha,
                    "canonical file content mismatch"
                );
                to.write_all(&bytes)?;
            }
            _ => anyhow::bail!("no exact preservation reference"),
        }
        Ok(())
    }

    fn check_reference(&self, reference: &Path, authority_dir: &Path) -> Result<()> {
        ensure!(
            !files::same_or_inside(reference, self.out)
                && !self
                    .retiring
                    .is_some_and(|root| files::same_or_inside(reference, root))
                && !self
                    .restoring
                    .is_some_and(|dir| files::same_or_inside(dir, authority_dir)),
            "reference overlaps package store, retiring source or restore destination"
        );
        Ok(())
    }
}

pub fn recover(out: &Path, id: &str, pin: &str, action: &str, args: &[String]) -> Result<Value> {
    let out = files::directory(out)?;
    let r = receipt(&out, id, Some(pin))?;
    let dest = out.join(id);
    verify_package(&dest, &r)?;
    let records = completion_records(&dest, &r)?;
    let (sha, destination) = match (action, args) {
        ("list", []) => {
            return Ok(
                json!({"id":id,"receipt_sha256":pin,"records":records.iter().map(|item| {
            let origins = item.origins.iter().map(|o| &o.path).collect::<Vec<_>>();
            let location = item.exact_archive.as_ref().map(|path| Coverage::BatchArchive { workspace: id.into(), path: path.clone() });
            json!({"id":item.id,"sha256":item.sha256,"logical_bytes":item.logical_bytes,"origins":origins,
                "decision":item.decision,"location":location.as_ref().or(item.coverage.as_ref())})
        }).collect::<Vec<_>>()}),
            );
        }
        ("verify", [sha]) => (sha, None),
        ("restore", [sha, destination]) => (sha, Some(destination)),
        _ => anyhow::bail!("invalid recover operation or arguments"),
    };
    ensure!(files::is_hash(sha), "invalid source digest");
    let mut matched = records
        .iter()
        .filter(|item| item.sha256.as_ref() == Some(sha));
    let item = matched
        .next()
        .context("source digest not found in completion records")?;
    ensure!(matched.next().is_none(), "ambiguous source digest");
    if let Some(raw) = destination {
        let name = raw.rsplit(['/', '\\']).next().unwrap_or_default();
        let path = Path::new(raw);
        ensure!(
            portable_archive_path(name) && path.file_name().is_some_and(|part| part == name),
            "invalid restore destination filename"
        );
        let parent = files::directory(
            path.parent()
                .context("destination needs a parent directory")?,
        )?;
        ensure!(
            !overlap(&out, &parent) && parent.ancestors().all(|dir| inventory::root_id(dir) != id),
            "invalid restore destination: overlaps package store or original source"
        );
        let dst = parent.join(name);
        ensure!(files::missing(&dst)?, "restore destination already exists");
        let mut reader = Reader::new(&out);
        reader.restoring = Some(&parent);
        publish_restore(&parent, &dst, |write| reader.copy_exact(&r, item, write))?;
        let mut restored = files::file(&dst)?;
        ensure!(
            restored.metadata()?.len() == item.logical_bytes
                && files::fingerprint(&mut restored)? == *sha,
            "restore readback mismatch"
        );
    } else {
        Reader::new(&out).copy_exact(&r, item, &mut io::sink())?;
    }
    Ok(
        json!({"id":id,"receipt_sha256":pin,"sha256":sha,"logical_bytes":item.logical_bytes,"status":if destination.is_some(){"RESTORED"}else{"VERIFIED"}}),
    )
}

fn copy_exact_from_manifest(
    pkg_dir: &Path,
    workspace_id: &str,
    restoring: Option<&Path>,
    item: &Record,
    to: &mut dyn Write,
) -> Result<()> {
    let sha = item
        .sha256
        .as_deref()
        .filter(|s| files::is_hash(s))
        .context("missing source digest")?;
    let len = item.logical_bytes;
    let check_ref = |reference: &Path, authority_dir: &Path| -> Result<()> {
        ensure!(
            !files::same_or_inside(reference, pkg_dir)
                && !restoring.is_some_and(|dir| files::same_or_inside(dir, authority_dir)),
            "reference overlaps package directory or restore destination"
        );
        Ok(())
    };
    if let Some(path) = &item.exact_archive {
        ensure!(
            item.coverage.is_none() && item.origins.iter().any(|o| o.path == *path),
            "invalid own archive reference"
        );
        let zip_bytes = files::read_bounded(files::file(&pkg_dir.join(ZIP))?, MAX_ARCHIVE + 64 * 1024)
            .context("packet archive could not be read")?;
        let mut archive = zip::ZipArchive::new(Cursor::new(zip_bytes))?;
        to.write_all(&verified_member(&mut archive, path, len, sha)?)?;
        return Ok(());
    }
    match &item.coverage {
        Some(Coverage::BatchArchive { workspace, path }) => {
            ensure!(
                workspace != workspace_id && files::is_hash(workspace),
                "invalid canonical workspace"
            );
            let store = files::directory(
                pkg_dir
                    .parent()
                    .context("manifest package has no parent store")?,
            )?;
            let sibling_zip = files::directory(&store.join(workspace))?.join(ZIP);
            let zip_bytes =
                files::read_bounded(files::file(&sibling_zip)?, MAX_ARCHIVE + 64 * 1024)
                    .context("canonical archive could not be read")?;
            let mut archive = zip::ZipArchive::new(Cursor::new(zip_bytes))?;
            to.write_all(&verified_member(&mut archive, path, len, sha)?)?;
        }
        Some(Coverage::Git {
            git_dir,
            commit,
            path,
            blob,
        }) => {
            ensure!(
                git_dir.is_absolute() && git::oid(commit) && files::safe_relative(path),
                "invalid independent Git reference"
            );
            let dir = files::directory(git_dir)?;
            check_ref(&dir, &dir)?;
            git::standalone(&dir)?;
            let tree = git::tree(&dir, commit)?;
            ensure!(
                tree.blobs.get(path) == Some(blob),
                "independent Git tree binding mismatch"
            );
            if let Err(err) = git::copy_verified_blob(&dir, blob, len, sha, to) {
                if !git::object_exists(&dir, blob).unwrap_or(false) {
                    anyhow::bail!(
                        "PRESERVED_OBJECT_MISSING: Git object {blob} is missing from mirror"
                    );
                }
                return Err(err);
            }
        }
        Some(Coverage::Vault {
            record,
            record_sha256,
            ..
        }) => {
            ensure!(
                record_sha256 == sha,
                "documentary reference is not exact preservation"
            );
            ensure!(
                record.is_absolute() && len <= 4 * 1024 * 1024,
                "invalid canonical file reference"
            );
            let parent = files::directory(record.parent().context("missing canonical parent")?)?;
            let path = parent.join(record.file_name().context("missing canonical filename")?);
            check_ref(&path, &parent)?;
            let bytes = files::read_bounded(files::file(&path)?, len)?;
            ensure!(
                bytes.len() as u64 == len && files::hash(&bytes) == sha,
                "canonical file content mismatch"
            );
            to.write_all(&bytes)?;
        }
        _ => anyhow::bail!("no exact preservation reference"),
    }
    Ok(())
}

pub fn recover_from_manifest(
    manifest_path: &Path,
    manifest_pin: &str,
    action: &str,
    args: &[String],
) -> Result<Value> {
    ensure!(files::is_hash(manifest_pin), "invalid manifest SHA-256");
    let pkg_dir = files::directory(
        manifest_path
            .parent()
            .context("manifest needs a parent directory")?,
    )?;
    let name = manifest_path
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| files::safe_relative(s))
        .context("invalid manifest filename")?;
    let path = pkg_dir.join(name);
    let raw = files::read_bounded(files::file(&path)?, files::MAX_ARTIFACT_JSON)?;
    ensure!(files::hash(&raw) == manifest_pin, "manifest digest mismatch");
    let mut manifest: Value = files::parse_json(&raw)?;
    let id = manifest["id"]
        .as_str()
        .filter(|s| files::is_hash(s))
        .context("invalid manifest workspace ID")?
        .to_owned();
    let snapshot = manifest["snapshot"]
        .as_str()
        .filter(|s| files::is_hash(s))
        .context("invalid manifest snapshot")?
        .to_owned();
    ensure!(
        manifest["schema"] == "workspace-evidence/1",
        "invalid manifest schema"
    );
    let records: Vec<Record> = serde_json::from_value(manifest["records"].take())?;
    ensure!(
        records.len() <= MAX_RECORDS,
        "manifest record limit exceeded"
    );
    let (sha, destination) = match (action, args) {
        ("manifest-list", []) => {
            return Ok(json!({
                "id": id,
                "snapshot": snapshot,
                "manifest_sha256": manifest_pin,
                "receipt_present": false,
                "source": "MANIFEST_ONLY",
                "records": records.iter().map(|item| {
                    let origins = item.origins.iter().map(|o| &o.path).collect::<Vec<_>>();
                    let location = item.exact_archive.as_ref().map(|p| Coverage::BatchArchive {
                        workspace: id.clone(),
                        path: p.clone(),
                    });
                    json!({
                        "id": item.id,
                        "sha256": item.sha256,
                        "logical_bytes": item.logical_bytes,
                        "origins": origins,
                        "decision": item.decision,
                        "location": location.as_ref().or(item.coverage.as_ref())
                    })
                }).collect::<Vec<_>>()
            }));
        }
        ("manifest-verify", [sha]) => (sha, None),
        ("manifest-restore", [sha, destination]) => (sha, Some(destination)),
        _ => anyhow::bail!("invalid manifest recover operation or arguments"),
    };
    ensure!(files::is_hash(sha), "invalid source digest");
    let mut matched = records
        .iter()
        .filter(|item| item.sha256.as_ref() == Some(sha));
    let item = matched
        .next()
        .context("source digest not found in manifest records")?;
    ensure!(matched.next().is_none(), "ambiguous source digest");
    if let Some(raw_dst) = destination {
        let dst_name = raw_dst.rsplit(['/', '\\']).next().unwrap_or_default();
        let dst_path = Path::new(raw_dst);
        ensure!(
            portable_archive_path(dst_name)
                && dst_path.file_name().is_some_and(|part| part == dst_name),
            "invalid restore destination filename"
        );
        let parent = files::directory(
            dst_path
                .parent()
                .context("destination needs a parent directory")?,
        )?;
        ensure!(
            !overlap(&pkg_dir, &parent)
                && parent.ancestors().all(|dir| inventory::root_id(dir) != id),
            "invalid restore destination: overlaps package directory or original source"
        );
        let dst = parent.join(dst_name);
        ensure!(files::missing(&dst)?, "restore destination already exists");
        publish_restore(&parent, &dst, |write| {
            copy_exact_from_manifest(&pkg_dir, &id, Some(&parent), item, write)
        })?;
        let mut restored = files::file(&dst)?;
        ensure!(
            restored.metadata()?.len() == item.logical_bytes
                && files::fingerprint(&mut restored)? == *sha,
            "restore readback mismatch"
        );
    } else {
        copy_exact_from_manifest(&pkg_dir, &id, None, item, &mut io::sink())?;
    }
    Ok(json!({
        "id": id,
        "snapshot": snapshot,
        "manifest_sha256": manifest_pin,
        "receipt_present": false,
        "source": "MANIFEST_ONLY",
        "sha256": sha,
        "logical_bytes": item.logical_bytes,
        "status": if destination.is_some() { "RESTORED" } else { "VERIFIED" }
    }))
}

fn publish_restore(
    parent: &Path,
    dst: &Path,
    copy: impl FnOnce(&mut File) -> Result<()>,
) -> Result<()> {
    // A trusted, private destination parent is required. Stage on the same
    // filesystem; a hard link publishes only complete bytes without replacement.
    let mut slot = None;
    for index in 0..32 {
        let path = parent.join(format!(
            ".evidence-distill-restore-{}-{index}.tmp",
            std::process::id()
        ));
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(file) => {
                slot = Some((path, file));
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
            Err(e) => return Err(e.into()),
        }
    }
    let (temp, mut file) = slot.context("no unused restore staging name")?;
    let written = copy(&mut file).and_then(|()| file.sync_all().map_err(Into::into));
    drop(file);
    let published = written.and_then(|()| {
        fs::hard_link(&temp, dst).context("could not publish new restore destination")
    });
    let cleaned = fs::remove_file(&temp).context("could not remove restore staging file");
    cleaned?;
    published
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DependencyReview {
    schema: String,
    workspace_id: String,
    receipt_sha256: String,
    state: DependencyState,
    reviewed_at_unix_seconds: u64,
    static_references: Vec<crate::references::Observation>,
    #[serde(default)]
    prior_holds: Vec<ReviewHold>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReviewHold {
    hold_id: String,
    prior_receipt_sha256: String,
    state: HoldState,
    #[serde(default)]
    resolution_evidence_sha256: Option<String>,
}

#[derive(PartialEq, Eq, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
enum HoldState {
    Held,
    Resolved,
}

#[derive(Deserialize)]
#[serde(rename_all = "UPPERCASE")]
enum DependencyState {
    Clear,
    Active,
    Unresolved,
}

impl DependencyReview {
    fn load(path: &Path, pin: &str, root: &Path, id: &str, receipt_pin: &str) -> Result<Self> {
        ensure!(files::is_hash(pin), "invalid dependency review SHA-256");
        ensure!(
            path.is_absolute(),
            "dependency review must be an absolute local file path"
        );
        #[cfg(windows)]
        {
            use std::path::{Component, Prefix};
            ensure!(
                matches!(path.components().next(), Some(Component::Prefix(p))
                if matches!(p.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))),
                "dependency review must be an absolute local file path"
            );
        }
        let parent = files::directory(path.parent().context("missing dependency review parent")?)?;
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| files::safe_relative(s))
            .context("invalid dependency review filename")?;
        let path = parent.join(name);
        ensure!(
            !files::same_or_inside(&path, root),
            "dependency review is inside the retiring source"
        );
        let file = files::file(&path).context("cannot read dependency review evidence")?;
        let bytes = files::read_bounded(file, files::MAX_JSON)
            .context("cannot read dependency review evidence")?;
        ensure!(
            files::hash(&bytes) == pin,
            "dependency review digest mismatch"
        );
        let review: Self = files::parse_json(&bytes)
            .map_err(|_| anyhow::anyhow!("invalid dependency review evidence"))?;
        ensure!(
            review.schema == "dependency-review/2",
            "invalid dependency review schema"
        );
        ensure!(
            review.workspace_id == id,
            "dependency review workspace mismatch"
        );
        ensure!(
            review.receipt_sha256 == receipt_pin,
            "dependency review receipt mismatch"
        );
        review.verify_freshness()?;
        ensure!(
            review.prior_holds.len() <= 32,
            "invalid dependency review evidence"
        );
        let mut seen_holds = BTreeSet::new();
        for hold in &review.prior_holds {
            crate::config::text(&hold.hold_id, 128)
                .map_err(|_| anyhow::anyhow!("invalid dependency review evidence"))?;
            ensure!(
                seen_holds.insert(hold.hold_id.as_str())
                    && files::is_hash(&hold.prior_receipt_sha256),
                "invalid dependency review evidence"
            );
            match hold.state {
                HoldState::Held => anyhow::bail!(
                    "REVIEW_REQUIRED: UNRESOLVED_PRESERVATION_HOLD: prior hold {} ({}) is unresolved",
                    hold.hold_id,
                    hold.prior_receipt_sha256
                ),
                HoldState::Resolved => {
                    ensure!(
                        hold.resolution_evidence_sha256
                            .as_deref()
                            .is_some_and(files::is_hash),
                        "REVIEW_REQUIRED: UNRESOLVED_PRESERVATION_HOLD: resolved prior hold {} lacks resolution_evidence_sha256",
                        hold.hold_id
                    );
                }
            }
        }
        match review.state {
            DependencyState::Clear => Ok(review),
            DependencyState::Active => {
                anyhow::bail!("REVIEW_REQUIRED: active operational dependency")
            }
            DependencyState::Unresolved => {
                anyhow::bail!("REVIEW_REQUIRED: unresolved operational dependencies")
            }
        }
    }

    fn verify_freshness(&self) -> Result<()> {
        const MAX_AGE_SECONDS: u64 = 300;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        ensure!(
            now.checked_sub(self.reviewed_at_unix_seconds)
                .is_some_and(|age| age <= MAX_AGE_SECONDS),
            "REVIEW_REQUIRED: stale or future dependency review"
        );
        Ok(())
    }
}

pub fn retirement_check(
    c: &Config,
    out: &Path,
    root: &Path,
    pin: &str,
    review_path: &Path,
    review_pin: &str,
) -> Result<Value> {
    let out = files::directory(out)?;
    let root = files::directory(root)?;
    ensure!(!overlap(&out, &root), "output overlaps source");
    let id = inventory::root_id(&root);
    let r = receipt(&out, &id, Some(pin))?;
    ensure!(
        r.recommendation == "READY_FOR_OWNER_REVIEW" && r.issues.is_empty(),
        "REVIEW_REQUIRED: UNRESOLVED_PRESERVATION_HOLD: completion receipt is not eligible"
    );
    let binding: Value = files::read_json(&out.join(".run.json"))?;
    let config = c.hash()?;
    let roots_array = binding["roots"].as_array();
    ensure!(
        binding["kind"] == "workspace-evidence/1"
            && binding["config"] == config
            && roots_array.is_some_and(|ids| ids.contains(&json!(id))),
        "batch config or workspace binding mismatch"
    );
    for sibling in roots_array.unwrap() {
        let sibling_id = sibling
            .as_str()
            .filter(|s| files::is_hash(s))
            .context("invalid workspace ID in batch binding")?;
        let sibling_receipt = out.join(".receipts").join(format!("{sibling_id}.json"));
        ensure!(
            !files::missing(&sibling_receipt)?,
            "REVIEW_REQUIRED: UNRESOLVED_PRESERVATION_HOLD: incomplete batch output (missing completion receipt for workspace {sibling_id})"
        );
    }
    let default = Workspace::default();
    let policy = c.workspaces.get(&id).unwrap_or(&default);
    ensure!(
        policy.operational_blockers.is_empty(),
        "REVIEW_REQUIRED: active operational dependency"
    );
    let dependency_review = DependencyReview::load(review_path, review_pin, &root, &id, pin)?;
    let (resolved_holds, hold_issues) = verify_prior_holds(&root, Some(&out), &id, policy)?;
    ensure!(
        hold_issues.is_empty(),
        "REVIEW_REQUIRED: {}",
        hold_issues[0]
    );
    ensure!(
        r.resolved_holds == resolved_holds,
        "REVIEW_REQUIRED: UNRESOLVED_PRESERVATION_HOLD: completion receipt hold resolutions do not match policy"
    );
    for review_hold in &dependency_review.prior_holds {
        let ev_sha = review_hold
            .resolution_evidence_sha256
            .as_deref()
            .unwrap_or_default();
        ensure!(
            resolved_holds.iter().any(|res| res.hold_id == review_hold.hold_id
                && res.prior_receipt_sha256 == review_hold.prior_receipt_sha256
                && res.evidence_sha256 == ev_sha),
            "REVIEW_REQUIRED: UNRESOLVED_PRESERVATION_HOLD: prior hold {} ({}) lacks verified hash-bound resolution in receipt and policy",
            review_hold.hold_id,
            review_hold.prior_receipt_sha256
        );
    }
    ensure!(
        !policy.prior_holds.is_empty()
            || !dependency_review.prior_holds.is_empty()
            || policy.acknowledge_no_prior_holds,
        "REVIEW_REQUIRED: PRIOR_HOLDS_UNACKNOWLEDGED: no prior_holds declared; declare and resolve any prior holds or set acknowledge_no_prior_holds after verifying no prior held receipts exist"
    );
    let inv = inventory::inspect_with_policy(&root, &policy.archive, &policy.profiles)?;
    ensure!(r.snapshot == inv.snapshot, "workspace snapshot changed");
    ensure!(
        inv.issues.is_empty()
            && (policy.acknowledge_filters
                || inv
                    .entries
                    .iter()
                    .all(|e| e.filter == "vcs" || record_candidate(e, policy))),
        "REVIEW_REQUIRED: inventory limitations or missing filter acknowledgement"
    );

    let dest = out.join(&id);
    verify_package(&dest, &r)?;
    if let Some(artifact) = r.artifacts.get(MANIFEST) {
        let bytes = read_verified(&dest, artifact, MANIFEST, files::MAX_ARTIFACT_JSON)?;
        let manifest: Value = files::parse_json(&bytes)?;
        ensure!(
            manifest["blocking_findings"]
                .as_array()
                .is_some_and(|a| a.is_empty())
                && manifest["inventory_issues"]
                    .as_object()
                    .is_some_and(|o| o.is_empty()),
            "REVIEW_REQUIRED: UNRESOLVED_PRESERVATION_HOLD: packet manifest contains unresolved blocking findings or inventory issues"
        );
    }
    let records = completion_records(&dest, &r)?;
    verify_review_inputs(&inv, policy, &records)?;
    ensure!(
        !policy.reference_authorities.is_empty()
            || policy.acknowledge_no_reference_authorities,
        "REVIEW_REQUIRED: no reference_authorities declared; declare authorities or set acknowledge_no_reference_authorities after manual review"
    );
    let mut reader = Reader::new(&out);
    reader.retiring = Some(&root);
    let mut mirror_objects: BTreeMap<PathBuf, BTreeSet<String>> = BTreeMap::new();
    for item in &records {
        if let Some(Coverage::Git {
            git_dir,
            commit,
            blob,
            ..
        }) = &item.coverage
        {
            ensure!(
                git_dir.is_absolute() && git::oid(commit) && git::oid(blob),
                "invalid independent Git reference"
            );
            let dir = files::directory(git_dir)?;
            reader.check_reference(&dir, &dir)?;
            let set = mirror_objects.entry(dir).or_default();
            set.insert(commit.clone());
            set.insert(blob.clone());
        }
    }
    let mut verified_git_mirrors = BTreeSet::new();
    let mut mirror_reachable = BTreeMap::new();
    for (dir, required) in &mirror_objects {
        let mut query = required.clone();
        for repo in &inv.repositories {
            if let Some(head) = &repo.commit {
                query.insert(head.clone());
            }
        }
        let found = git::reachable_from_refs(dir, &query)
            .map_err(|err| anyhow::anyhow!("REVIEW_REQUIRED: {err:#}"))?;
        let missing: Vec<&String> = required.difference(&found).collect();
        if !missing.is_empty() {
            for oid in &missing {
                if !git::object_exists(dir, oid)? {
                    anyhow::bail!(
                        "REVIEW_REQUIRED: PRESERVED_OBJECT_MISSING: Git object {oid} is missing from mirror"
                    );
                }
            }
            anyhow::bail!(
                "REVIEW_REQUIRED: UNREACHABLE_PRESERVED_OBJECT: Git object {} is not reachable from any ref in mirror",
                missing[0]
            );
        }
        verified_git_mirrors.insert(dir.clone());
        mirror_reachable.insert(dir.clone(), found);
    }
    let (verified_repos, repo_issues) = verify_repositories(
        &root,
        Some(&out),
        &inv,
        policy,
        &verified_git_mirrors,
        Some(&mirror_reachable),
    )?;
    ensure!(
        repo_issues.is_empty(),
        "REVIEW_REQUIRED: {}",
        repo_issues[0]
    );
    ensure!(
        r.verified_repositories == verified_repos,
        "REVIEW_REQUIRED: UNCOVERED_VCS_REPOSITORY: completion receipt repository coverage does not match verified inventory"
    );
    let mut exact = 0;
    for item in &records {
        ensure!(
            item.decision != Label::Unknown,
            "REVIEW_REQUIRED: unresolved record {}",
            item.id
        );
        let sha = item.sha256.as_deref().context("missing source digest")?;
        if let Some(review) = &item.owner_review {
            ensure!(
                policy.reviewed.get(sha) == Some(review) && review_label(review) == item.decision,
                "REVIEW_REQUIRED: owner disposition mismatch"
            );
        } else if let Some(Coverage::BatchFinding {
            workspace,
            record_id,
        }) = &item.coverage
        {
            let other = receipt(&out, workspace, None)?;
            let package = out.join(workspace);
            verify_package(&package, &other)?;
            let reviewed = policy.reviewed.get(sha);
            ensure!(
                matches!(reviewed, Some(Review::Distilled { .. }))
                    && completion_records(&package, &other)?
                        .iter()
                        .any(|row| row.id == *record_id
                            && row.decision == Label::Retain
                            && row.owner_review.as_ref() == reviewed),
                "REVIEW_REQUIRED: missing canonical owner-reviewed finding"
            );
        } else {
            reader.copy_exact(&r, item, &mut io::sink())?;
            exact += 1;
        }
    }
    let references = crate::references::verify(
        &policy.reference_authorities,
        &dependency_review.static_references,
        &root,
        &out,
        &inv,
        policy.acknowledge_no_reference_authorities,
    )?;
    // Inventory and recoverability checks may outlast an otherwise fresh review.
    dependency_review.verify_freshness()?;
    let recovery_inputs = json!({
        "receipt_path": format!(".receipts/{id}.json"),
        "receipt_sha256": pin,
        "manifest_path": r.artifacts.contains_key(MANIFEST).then(|| format!("{id}/{MANIFEST}")),
        "manifest_sha256": r.artifacts.get(MANIFEST).map(|a| &a.sha256),
        "archive_path": r.artifacts.contains_key(ZIP).then(|| format!("{id}/{ZIP}")),
        "archive_sha256": r.artifacts.get(ZIP).map(|a| &a.sha256),
    });
    Ok(
        json!({"status":"PRESERVATION_GATE_PASS","id":id,"snapshot":r.snapshot,"receipt_sha256":pin,"config_sha256":config,"dependency_review_sha256":review_pin,"reviewed_at_unix_seconds":dependency_review.reviewed_at_unix_seconds,"static_references_verified":references,"exact_records_verified":exact,"repositories_verified":verified_repos.len(),"holds_resolved":resolved_holds.len(),"recovery_inputs":recovery_inputs,"size_exception":r.size_exception}),
    )
}

fn verify_review_inputs(inv: &Inventory, policy: &Workspace, records: &[Record]) -> Result<()> {
    let mut paths = inv
        .entries
        .iter()
        .filter(|e| record_candidate(e, policy))
        .map(|e| (e.path.as_str(), e))
        .collect::<BTreeMap<_, _>>();
    for record in records {
        ensure!(!record.origins.is_empty(), "empty completion record");
        for origin in &record.origins {
            let e = paths
                .remove(origin.path.as_str())
                .context("unexpected or duplicate review input")?;
            ensure!(
                e.sha256 == record.sha256 && e.logical_bytes == record.logical_bytes,
                "review input digest or size mismatch"
            );
        }
    }
    ensure!(paths.is_empty(), "completion omits review inputs");
    Ok(())
}
