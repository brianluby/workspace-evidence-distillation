---
name: workspace-evidence-distillation
description: Use when distilling completed workspace evidence.
version: 0.1.0
platforms: [windows]
metadata:
  hermes:
    tags: [evidence, recovery, retention]
---

# Workspace Evidence Distillation

Draft for controller installation. Use the standalone `evidence-distill` CLI to collect a compact knowledge summary and recommend retirement. It does not retire workspaces, edit a vault, or configure providers.

## When to Use

- An owner explicitly names completed workspaces and wants to preserve decisions, findings, and recovery dependencies.
- Do not use for automatic cleanup, an entire backlog, raw-backup creation, or archiving sensitive material.

## Procedure

1. Load the repository's `README.md`, `CONFIG.md`, `RECOVERY.md`, and `OPERATIONS.md` with `read_file`. Verify the build/binary used and the applicable Cargo scope; do not edit lifecycle metadata.
2. Use `terminal(command="evidence-distill inventory <explicit-workspace>")`. Verify the result and allocations before preparing the reviewed policy. Keep inventory local.
3. Select durable knowledge or a pinned existing record; mark old gaps separately from operational dependencies. Review the exact excerpt and its digest before approving any sharing. Do not procure keys or route a paid alternative automatically.
4. Use `terminal(command="evidence-distill batch --offline <config> <separate-output> <explicit-workspace>")`. Use `--live` only with separate authorization and vetted provider/privacy limits. Preserve and inspect the completion receipt and optional package before conveying a recommendation.
5. Name exact review inputs, preserve their bytes or independently verified originals, and verify recovery without session history. Declare every known static entry point and config that can reference the retirement candidate under `reference_authorities` before requesting a check; an undeclared authority is outside the gate. For each exact retirement candidate, require a passing `retirement-check` against the receipt/config pins and a fresh, separately pinned controller dependency review before packet construction and immediately before the separately approved operation. Never convert `REVIEW_REQUIRED` using a family note, or treat a successful check as approval. Follow [Operations](../../OPERATIONS.md).

## Pitfalls

- Matching a local Git blob is not independent recovery. Use an exact external commit/blob proof or a verified canonical record.
- An absent historical log is not automatically a blocker. `UNKNOWN` and missing present dependencies need owner review.
- Resume against the same bound output without resetting provider journal or rewriting old receipts.

## Verification

Use `read_file` to inspect the final receipt and summary. Recompute artifact hashes and confirm scope and output paths. Report `NOT_RUN` for any provider or regression route not exercised. Do not install this draft or change a Hermes profile as part of workspace distillation.
