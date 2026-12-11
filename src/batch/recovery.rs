//! Reads completed packages without the source tree, provider, or session state.
use super::*;
use std::{
    fs::{File, OpenOptions},
    io,
    time::{SystemTime, UNIX_EPOCH},
};

fn receipt(out: &Path, id: &str, expected: Option<&str>) -> Result<Receipt> {
    ensure!(files::is_hash(id), "invalid workspace ID");
    let dir = files::directory(&out.join(".receipts"))?;
    let raw = files::read_bounded(
        files::file(&dir.join(format!("{id}.json")))?,
        files::MAX_JSON,
    )?;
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
                git::copy_verified_blob(&dir, blob, len, sha, to)?;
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
        "REVIEW_REQUIRED: completion receipt is not eligible"
    );
    let binding: Value = files::read_json(&out.join(".run.json"))?;
    let config = c.hash()?;
    ensure!(
        binding["kind"] == "workspace-evidence/1"
            && binding["config"] == config
            && binding["roots"]
                .as_array()
                .is_some_and(|ids| ids.contains(&json!(id))),
        "batch config or workspace binding mismatch"
    );
    let default = Workspace::default();
    let policy = c.workspaces.get(&id).unwrap_or(&default);
    ensure!(
        policy.operational_blockers.is_empty(),
        "REVIEW_REQUIRED: active operational dependency"
    );
    let dependency_review = DependencyReview::load(review_path, review_pin, &root, &id, pin)?;
    let inv = inventory::inspect_with_policy(&root, &policy.archive, &policy.profiles)?;
    ensure!(r.snapshot == inv.snapshot, "workspace snapshot changed");
    ensure!(
        inv.issues.is_empty()
            && (policy.acknowledge_filters
                || inv.entries.iter().all(|e| record_candidate(e, policy))),
        "REVIEW_REQUIRED: inventory limitations or missing filter acknowledgement"
    );

    let dest = out.join(&id);
    verify_package(&dest, &r)?;
    let records = completion_records(&dest, &r)?;
    verify_review_inputs(&inv, policy, &records)?;
    ensure!(
        !policy.reference_authorities.is_empty()
            || policy.acknowledge_no_reference_authorities,
        "REVIEW_REQUIRED: no reference_authorities declared; declare authorities or set acknowledge_no_reference_authorities after manual review"
    );
    let mut reader = Reader::new(&out);
    reader.retiring = Some(&root);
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
    Ok(
        json!({"status":"PRESERVATION_GATE_PASS","id":id,"snapshot":r.snapshot,"receipt_sha256":pin,"config_sha256":config,"dependency_review_sha256":review_pin,"static_references_verified":references,"exact_records_verified":exact,"size_exception":r.size_exception}),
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
