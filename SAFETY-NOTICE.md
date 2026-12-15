# Safety notice: preservation durability (fixed in v0.1.1)

**Status: fixed in `v0.1.1`.** Affected: `v0.1.0` and `main` before `v0.1.1`. Upgrade before
running retirement again. If you have mirrors created with an affected version, read the mitigation
section below before any repository maintenance.

## Affected versions

- `v0.1.0` (the current release)
- `main` before the corrective `v0.1.1` release

## What is affected

In affected versions:

- Git objects written during preservation may be left **unreachable from any ref**. An ordinary
  `git gc`/`git prune` can then permanently delete preserved evidence.
- Nested Git repositories (for example a task worktree inside a larger workspace) may be
  classified as regenerable `generated` content without verified preservation coverage, so their
  commit identity can be lost even when the working-tree files are preserved.
- Retirement authorization does not verify that preserved objects are reachable or that nested
  repositories are covered.
- Recovery via `recover list` requires a completion receipt that the tool does not itself retain
  as durable evidence.

No data loss is claimed for any specific deployment. This is a preventive notice.

## Mitigation until v0.1.1

1. Do not prune or garbage-collect a preservation mirror. Treat it as read-only evidence.
2. Keep the completion receipt and packet manifest together with the mirror.
3. Before any maintenance, anchor preserved objects with a ref and verify:

   ```bash
   git --git-dir <mirror> rev-list --objects --all   # must succeed
   git --git-dir <mirror> fsck --connectivity-only   # must report no missing objects
   ```

   Every preserved object must be reachable from a ref. If it is not, create an anchor commit and
   ref (a synthetic tree containing the preserved objects) rather than deleting anything.
4. For a nested repository, confirm that the mirror contains a ref that reaches its HEAD, or keep
   an exact archive of its object store.
5. If a workspace was retired and the receipt is missing, restore from the mirror by object id and
   verify each restored file against its recorded hash. Do not fabricate a receipt.

## Corrective release

`v0.1.1` adds fail-closed checks for nested-repository coverage, durable object reachability,
unresolved preservation holds, and recovery-input retention. See the release notes for the
documented procedure and the regression evidence.
