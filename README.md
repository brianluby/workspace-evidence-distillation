# Workspace Evidence Distillation CLI

`evidence-distill` turns explicit, completed workspaces into reviewable retirement recommendations. It inventories and measures originals in place, extracts only selected knowledge, and writes new artifacts exclusively under a separate output root. **It never edits, moves, or deletes a source.** It is not a backup tool, garbage collector, or authorization to retire anything.

> **Safety notice:** preservation mirrors created with `v0.1.0` or earlier `main` must not be pruned or garbage-collected. This is fixed in `v0.1.1`; see [SAFETY-NOTICE.md](SAFETY-NOTICE.md) and [release notes](RELEASE-NOTES-0.1.1.md) for affected behavior, mitigation and recovery.

## Install

Prerequisites: stable Rust 1.89 or newer with Cargo, and Git on `PATH` for local recoverability checks. On Windows, provide the MSVC Rust toolchain and its linker prerequisites. Windows/MSVC is the validation target. There is no implicit global configuration or state: every command takes its inputs as arguments, and `batch`, `regression --live`, and `retirement-check` read an explicit JSON configuration file that you pass in. Offline commands never use the network.

```text
git clone https://github.com/pukeishon/workspace-evidence-distillation evidence-distill
cd evidence-distill
cargo build --release --locked
```

The binary is `target/release/evidence-distill` (`evidence-distill.exe` on Windows); copy it to a directory on `PATH` or invoke it by path. In a governed build environment use the approved managed launch path (see [Operations](OPERATIONS.md) for test and setup notes).

## Run

Examples below use `evidence-distill` for the built binary:

```text
evidence-distill identity WORKSPACE
evidence-distill inventory WORKSPACE
evidence-distill inventory --profile python --profile typescript WORKSPACE
evidence-distill batch --offline CONFIG.json EMPTY_OUTPUT WORKSPACE [WORKSPACE...]
evidence-distill batch --live CONFIG.json EMPTY_OUTPUT WORKSPACE [WORKSPACE...]
evidence-distill retirement-check CONFIG.json OUTPUT WORKSPACE RECEIPT_SHA256 DEPENDENCY_REVIEW.json DEPENDENCY_REVIEW_SHA256
evidence-distill recover list OUTPUT WORKSPACE_ID RECEIPT_SHA256
evidence-distill recover verify OUTPUT WORKSPACE_ID RECEIPT_SHA256 SOURCE_SHA256
evidence-distill recover restore OUTPUT WORKSPACE_ID RECEIPT_SHA256 SOURCE_SHA256 DESTINATION
evidence-distill recover manifest-list MANIFEST.json MANIFEST_SHA256
evidence-distill recover manifest-verify MANIFEST.json MANIFEST_SHA256 SOURCE_SHA256
evidence-distill recover manifest-restore MANIFEST.json MANIFEST_SHA256 SOURCE_SHA256 DESTINATION
evidence-distill regression --offline
evidence-distill regression --corpus fixtures/evidence/critical
evidence-distill regression --corpus fixtures/evidence/holdout
evidence-distill regression --corpus fixtures/evidence/negative
evidence-distill regression --predictions PREDICTIONS.json
evidence-distill regression --live CONFIG.json EMPTY_OUTPUT
evidence-distill unit-check [--manifest FILE] [--probe-external] [--receipt REF_ID=FILE]... [--as-of RFC3339Z] WORKSPACE
evidence-distill unit-manifest --spec SPEC.json [--bind-root] WORKSPACE
```

Create the output directory first, outside every source. `{}` is a valid offline config. `inventory` emits local metadata to stdout; it is not a provider packet. `batch --offline` never checks credentials or calls providers; unreviewed knowledge stays `UNKNOWN`. With `--live`, ordinary decision and generation use the approved `share` channel; optional cohort analysis has a separate full-text opt-in described below. No stage silently falls back. A completed workspace has a digest-bound receipt; a repeat invocation rechecks local inventory and artifacts, not inference or packaging.

`retirement-check` fails closed when `reference_authorities` is empty unless `acknowledge_no_reference_authorities` is set after a manual check of operational entrypoints, when no `prior_holds` are declared unless `acknowledge_no_prior_holds` is explicitly set (`PRIOR_HOLDS_UNACKNOWLEDGED`; never suppresses declared holds), when any discovered `.git` repository or gitdir pointer lacks verified mirror reachability or an exact object-store archive (`UNCOVERED_VCS_REPOSITORY`, never cleared by `acknowledge_filters`), when any declared Git mirror object is missing, unreachable from `refs/*`, or in a non-traversable mirror (`PRESERVED_OBJECT_MISSING`, `UNREACHABLE_PRESERVED_OBJECT`, `MIRROR_NOT_TRAVERSABLE`), or when an earlier preservation hold or incomplete batch remains unresolved (`UNRESOLVED_PRESERVATION_HOLD`). Ecosystem `profiles` (Rust, C/C++, Python, JavaScript/TypeScript, Go) only classify known generated artifacts; they never authorize retirement. **Migration note:** a pre-candidate output store cannot be resumed for a workspace with Git coverage because completion receipts now bind `verified_repositories` and `resolved_holds`; preserve the prior output and start a new reviewed run.

### Manual mirror-restore procedure

1. **Standard recovery (preferred):** retain `.receipts/<workspace-id>.json` alongside `<workspace-id>/MANIFEST.json` and any `ESSENTIAL.zip` or bare Git mirror reported under `recovery_inputs`. Use `recover list`, `recover verify`, and `recover restore` with the independently pinned `RECEIPT_SHA256`.
2. **When the completion receipt is missing (`MISSING_COMPLETION_RECEIPT`):** do not fabricate a receipt. Verify the pinned `MANIFEST.json` digest and run `recover manifest-list`, `recover manifest-verify`, and `recover manifest-restore` to restore archived or Git-mirrored files with exact SHA-256 readback verification (`receipt_present: false`).
3. **Manual Git mirror extraction and anchoring:** if objects exist in a standalone bare mirror but are not yet reachable from any ref (`UNREACHABLE_PRESERVED_OBJECT`), inspect the mirror read-only (`git --git-dir MIRROR.git rev-list --objects --glob=refs/*`), anchor traversable commits explicitly under a dedicated ref namespace (for example `git --git-dir MIRROR.git update-ref refs/wed/anchored/<name> <commit>`), and re-verify reachability before retirement or `git gc`. To extract a verified blob directly from a mirror without modifying it, run `git --git-dir MIRROR.git cat-file blob <blob-oid> > DESTINATION` and verify its SHA-256 against the `MANIFEST.json` record. Never fabricate commits or ancestry for non-traversable objects.

The normal package is `SUMMARY.md` and `MANIFEST.json`, plus optional `ESSENTIAL.zip` of individually justified originals. Fully redundant work with nothing new to preserve yields **no package**; a completion receipt still keeps provenance and the recommendation. Default target is **over 99% physical reduction**. Exceeding the target records an owner-review exception, not permission to drop material evidence.

Exit codes: `0` command completed (check the recommendation separately); `1` regression scored and did not match the gold criteria; `2` invalid input, integrity/policy refusal, or incomplete execution. An error does not erase previous completed workspaces or ledger attempts. A `REVIEW_REQUIRED` receipt is ineligible for retirement. `READY_FOR_OWNER_REVIEW` is not a preservation check; `PRESERVATION_GATE_PASS` verifies evidence only and does not approve or perform retirement.

## Offline release gate

From the checkout, run the three `regression --corpus` commands above. `critical` and `holdout` must pass independently; `negative` must fail with exit 1 and the specified evidence failures. `cargo test --locked --offline --test regression` checks those outcomes. The gate inventories small workspace trees, checks duplicate origins and verifies archive bytes and independent vault copies. It makes no provider requests and writes no packages.

`regression --offline` remains the frozen all-UNKNOWN comparator (exit 1). Precision is `null` when there are no REDUNDANT predictions. See [metrics, fixture layout and holdout policy](CONFIG.md#offline-regression-gate) for denominators and why matching labels alone cannot pass the corpus gate.

## Demo

In Bash or Git Bash on Windows, from the directory that contains `demo-workspace` (add a few plain UTF-8 text files to it first):

```text
evidence-distill identity demo-workspace
evidence-distill inventory demo-workspace
echo '{}' > offline-config.json
mkdir out
evidence-distill batch --offline offline-config.json out demo-workspace
```

In Windows PowerShell, write the config without a BOM (PowerShell 5.1 `Out-File` writes UTF-16LE, which the CLI rejects): `[IO.File]::WriteAllText("$PWD\offline-config.json", "{}")`, then run the same `batch` line.

`{}` is a valid offline config: no credentials are read and no provider is called. The output directory must be pre-created, outside every source; an output inside the workspace is refused (`output overlaps source`). Every unreviewed record stays `UNKNOWN`, so the recommendation is `REVIEW_REQUIRED`; `out/<workspace-id>/` receives `MANIFEST.json` and `SUMMARY.md`. For the optional advisory long-context analysis, start from `examples/savant-analysis.json`, set `SUBQ_API_KEY`, list reviewed candidate documents under `workspaces.<id>.analysis_include`, and run `batch --live` into a fresh, empty output directory (an output directory is bound to its mode and config and cannot be reused for a different run) (see [Providers](PROVIDERS.md#long-context-xl-analysis-on-subq-savant) and [Configuration](CONFIG.md#optional-cohort-analysis)).

## Measured results

These figures come from the storage-recovery program that used this CLI on one Windows host, as recorded in its operational records. They measure that program, not this CLI on arbitrary inputs.

| Measure | Value | Attribution |
|---|---|---|
| Disk space reclaimed | **216.59 GB** (201.71 GiB), measured | Sum of per-packet free-space deltas across four campaigns (C1 140.61 GB, C2 15.45 GB, C3 32.44 GB, C4 28.09 GB); each byte was freed once, packets ran sequentially |
| Model calls | **10** | One 2026-12-07 session over OpenRouter: 5 free-tier decision calls (Perplexity decider, $0) and 5 generation calls (Nemotron 3.5 Lightning); none used SubQ Savant, and the deterministic and preservation path made **0** calls |
| Tokens | **24,152** (20,578 input / 3,574 output) | The same 10 calls |
| Inference cost | **$0.0005303** | The same 10 calls, provider-reported; incurred entirely by the 5 generation calls |

Limitations, stated the same way they are recorded internally: the measurements come from a single host and are point-in-time; wall-clock time per campaign is not recorded (only tool time); the C3 nominal screen (42.36 GB) is larger than its measured delta and is not used (substituting it would give 198.42 GB, which reconciles an "approximately 200 GB" recollection, but it is not a measured figure); the cost is provider-reported for those specific models, not a price for other models or volumes; unrelated cleanup in the same period (about 45 GiB from another process, plus Temp and Cargo deletions) is excluded; GB is decimal (10^9 bytes), GiB binary.

## Logical units, sidecars, and external preservation

- **Unit manifests (`wed-unit/1`)**: `unit-manifest` seals an explicit `wed-unit-spec/1` contract into a read-only `wed-unit/1` manifest (optionally pinned to root identity and volume serial with `--bind-root`) without scraping directories. `unit-check` checks completeness strictly against a declared manifest (`--manifest` or `<WORKSPACE>/wed-unit.json`). When no manifest is present, it reports `UNVERIFIABLE` (`UNVERIFIABLE_RETAIN`) and never claims `COMPLETE`; a mismatched `root_binding` fails as `BROKEN_REF`, while a manifest without `root_binding` is explicitly reported as `root_binding_status: UNBOUND`. Completeness, preservation, and retirement are reported as separate axes (`retirement.status` is always `NOT_EVALUATED`; `--profile` is deferred and rejected on `unit-check`).
- **External sidecar ingestion (`wed-sidecar/1`)**: opt-in validation of declarative JSON sidecars from external tools (`ocr`, `document_parse`, `transcription`, `media_metadata`, bounded to 256 KiB) with three-way source-byte binding, extractor identity checks, and explicit coverage limitations. The CLI never bundles or invokes extraction engines. Sidecar ingestion is strictly association-only (`ASSOCIATION_ONLY_SOURCE_IS_TRUTH`): it never upgrades completeness and never reaches a preserved or retirable disposition.
- **External-preservation references (`wed-preservation/1`)**: opt-in read-only local probing (`--probe-external`) and SHA-256-pinned declarative receipts (`--receipt REF_ID=FILE`, optional `--as-of RFC3339Z`) for declared `external_refs`, reporting separate `primary_availability` and `assurance` (`CONTRADICTED` -> `EXPIRED` -> `INSUFFICIENT` -> `ATTESTED` -> `CORROBORATED` -> `INDEPENDENT_CORROBORATED`) axes. Receipts are declarative claims bound by digest: a receipt never upgrades completeness or primary availability, an expired or contradicted required reference can leave preservation `UNPRESERVED`, and a receipt alone never grants preservation (`VERIFIED_EXACT` / `PRESERVED_COMPLETE`) or retirement without local multi-volume corroboration of independent copies satisfying the assurance prerequisites. Even `PRESERVED_COMPLETE` never authorizes retirement.

## Long-context analysis with SubQ Savant

WED XL sends one opt-in cohort of admitted documents to SubQ Savant 1.4 so it can trace dependency chains and compare claims with source evidence across files in the same request. The CLI checks citations locally and writes a separate `ANALYSIS.json`. A cited hypothesis is not proof, and this report never feeds the retirement gate. For live runs, use the compatible analysis route and explicitly list the documents under `analysis_include`; this can send whole files, not only approved excerpts. See [Configuration](CONFIG.md#optional-cohort-analysis) before using live analysis and [Validation](VALIDATION.md#long-context-evidence) for the observed benefits and limits.

On a 101-document public corpus (CPython 3.14.9 standard library + llama.cpp `ggml` sources), one XL request used a median 479,065 input / 24,234 completion tokens and 244 s, versus 503,741 / 320,071 / 3,226.9 s summed for a 17-map + reduce baseline. Offline adjudication of the six completed XL reports found 21 distinct finding units, 13 of which the map-reduce output did not report - accumulated across runs, not produced by a single request. This is not an equal-compute comparison and does not establish intrinsic superiority of either method. Corpus pins, admission lists, commands, scoring and reproduction limits: [docs/DEMO-XL.md](docs/DEMO-XL.md).

- [Configuration](CONFIG.md): approved packets, owner findings, retention and spend.
- [Providers](PROVIDERS.md): routes, controls, pricing limits, telemetry and caveats.
- [Recovery](RECOVERY.md): exact Git/vault proof, cross-workspace citations and receipts.
- [Operations](OPERATIONS.md): scope, batch procedure, verification and interruptions.
- [Validation](VALIDATION.md): executed gates, PoC measurements and non-claims.
- [XL vs map-reduce demo](docs/DEMO-XL.md): corpus pins, admission lists, commands, scoring and reproduction limits.
- [Apache License 2.0](LICENSE).
