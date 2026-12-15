# v0.1.1 - preservation durability and nested VCS coverage

Corrective release. Affected: `v0.1.0` and `main` before this release. See
[SAFETY-NOTICE.md](SAFETY-NOTICE.md) for the advisory text.

## What was wrong

1. **Unanchored preservation objects.** Git objects written during preservation could be left
   unreachable from any ref. A routine `git gc`/`git prune` could then delete preserved evidence.
2. **Nested repositories treated as regenerable.** Any path component named `.git` was classified
   `generated`, without checking that the repository it belongs to was actually preserved. A task
   worktree inside a larger workspace could therefore lose its commit identity.
3. **Retirement authorization did not verify preservation coverage.** The gate did not require
   preserved objects to be reachable, nor nested repositories to be covered by a mirror ref or an
   exact object-store archive.
4. **Holds could be superseded.** A held preservation result could be followed by a later
   receipt-eligible decision without an explicit, hash-bound resolution.
5. **Recovery inputs were not durable.** `recover list/verify/restore` require a completion receipt
   that the tool did not itself retain as evidence.

## What changed

- `.git` entries are classified `vcs`, never `generated`. Repositories are discovered with safe
  in-workspace gitdir/`commondir` resolution; linked, external, UNC or escaping gitdirs fail closed.
- Every discovered repository needs verified coverage: a mirror ref reaching its `HEAD`, or an
  exact byte-verified object-store archive. `acknowledge_filters` cannot clear this.
- `retirement-check` verifies that every preserved object is reachable from a ref in its declared
  mirror, and that the mirror is traversable. Distinct outcomes are reported for
  `MIRROR_NOT_TRAVERSABLE`, `PRESERVED_OBJECT_MISSING` and `UNREACHABLE_PRESERVED_OBJECT`.
- Reachability is computed once per mirror per run, not once per record.
- `acknowledge_no_prior_holds` is required when no hold is declared; a declared hold still needs a
  hash-bound resolution and is never suppressed by the acknowledgement.
- `batch` and `retirement-check` publish the receipt path and digest. A missing receipt reports
  `MISSING_COMPLETION_RECEIPT`. New read-only `recover manifest-list|verify|restore` commands
  verify and restore bytes from a SHA-256-pinned `MANIFEST.json` without fabricating a receipt.

## Mitigation and recovery

If you created preservation mirrors with an affected version:

1. Do not run `git gc`, `git prune` or `git repack` on them.
2. Keep the completion receipt and packet manifest with the mirror.
3. Anchor preserved objects with a ref before any maintenance, then verify:
   `git --git-dir <mirror> rev-list --objects --all` must succeed and
   `git --git-dir <mirror> fsck --connectivity-only` must report no missing objects.
4. For a nested repository, confirm a mirror ref reaches its `HEAD`, or keep an exact archive of
   its object store.

If a workspace was retired and the completion receipt is missing, use the pinned manifest:

```text
evidence-distill recover manifest-list   MANIFEST.json MANIFEST_SHA256
evidence-distill recover manifest-verify MANIFEST.json MANIFEST_SHA256 SHA256
evidence-distill recover manifest-restore MANIFEST.json MANIFEST_SHA256 SHA256 DESTINATION_FILE
```

Restored bytes are read back and compared to the recorded digest. A missing origin (object no
longer in the mirror) is reported, never silently skipped.

## Compatibility

- `dependency-review/2` is required; retained `/1` reviews must be re-issued.
- A pre-0.1.1 output store cannot be resumed for a workspace with Git coverage: the receipt now
  binds `verified_repositories` and `resolved_holds`. Preserve the old output and start a new
  reviewed run.
- New config and receipt fields are optional and omitted when unset, so existing config hashes are
  unchanged.

## Verification

- Windows/MSVC: 80 unit + 92 CLI (1 ignored, needs a second volume) + 9 regression tests passed;
  `cargo clippy --all-targets -- -D warnings` clean.
- Independent review of the change: `ACCEPT` after a delta re-review; no correctness, contract,
  privacy or schema regression found. Residual items are diagnostic NITs only.
