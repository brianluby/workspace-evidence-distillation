# Demo: WED XL vs map-reduce on a public corpus

This document records the long-context experiment behind the claim that the XL path surfaced findings the map-reduce output did not report, together with the corpus pins, admission lists, commands, scoring, and the parts that cannot be reproduced exactly.

## Result in one paragraph

On a 101-document public corpus, one SubQ Savant 1.4 request arm (median 479,065 input / 24,234 completion tokens, 244 s per successful call) produced 29 citation-checked rows, and an unrestricted 17-map + reduce baseline (503,741 input / 320,071 completion / 286,182 reasoning tokens, 3,226.9 s summed) produced 42 raw rows of which 39 passed the same citation check. Offline source adjudication collapsed the XL rows into 21 distinct finding units: 5 directly matched by map-reduce, 3 partial asyncio routes, and 13 unreported by map-reduce.

**The 29 rows and the 13 XL-only units accumulate across six completed XL reports** (five at the 128k cap, one earlier at 32,768); no single request produced them. The map-reduce arm used 13.21x the completion tokens, 12.51x the reasoning tokens and 13.22x the summed successful-call time of one median XL call. This is **not an equal-compute comparison**, and it does not establish that either method is intrinsically superior: the map-reduce output is broader by count and contains useful findings XL did not report.

## Corpus pins

- **CPython 3.14.9 standard library** (public release), 81 admitted documents.
- **llama.cpp `ggml/src`** (public source), 20 admitted documents.
- Two workspace roots; 101 documents total.
- Read-back size: 1,239,967 UTF-8 bytes. The map-reduce receipt recorded 1,239,927 bytes (40-byte difference).
- **Pin limitation:** the exact llama.cpp commit was not recorded in the retained evidence, so that half of the corpus cannot be pinned exactly. The CPython side is pinned by its 3.14.9 release.

## Admission lists (relative paths)

### llama.cpp ggml tree (20)

```text
CMakeLists.txt
ggml-alloc.c
ggml-backend-dl.cpp
ggml-backend-dl.h
ggml-backend-impl.h
ggml-backend-meta.cpp
ggml-backend-reg.cpp
ggml-backend.cpp
ggml-blas/CMakeLists.txt
ggml-blas/ggml-blas.cpp
ggml-cann/CMakeLists.txt
ggml-cann/acl_tensor.cpp
ggml-cann/acl_tensor.h
ggml-cann/aclnn_ops.cpp
ggml-cpu/amx/amx.h
ggml-cpu/amx/common.h
ggml-cpu/amx/mmq.h
ggml-cpu/arch/arm/cpu-feats.cpp
ggml-cpu/hbm.h
ggml-cpu/spacemit/repack.h
```

### CPython 3.14.9 standard library (81)

```text
__future__.py
__hello__.py
__phello__/__init__.py
__phello__/ham/__init__.py
__phello__/ham/eggs.py
__phello__/spam.py
_aix_support.py
_android_support.py
_apple_support.py
_collections_abc.py
_colorize.py
_compat_pickle.py
_ios_support.py
_markupbase.py
_opcode_metadata.py
_osx_support.py
_py_abc.py
_pyio.py
_pylong.py
_pyrepl/__main__.py
_pyrepl/_module_completer.py
_pyrepl/_threading_handler.py
_pyrepl/main.py
_pyrepl/terminfo.py
_pyrepl/trace.py
_pyrepl/types.py
_pyrepl/windows_eventqueue.py
_sitebuiltins.py
_threading_local.py
_weakrefset.py
abc.py
annotationlib.py
antigravity.py
ast.py
asyncio/__init__.py
asyncio/__main__.py
asyncio/base_events.py
asyncio/base_futures.py
asyncio/base_subprocess.py
asyncio/base_tasks.py
asyncio/constants.py
asyncio/coroutines.py
asyncio/events.py
asyncio/exceptions.py
asyncio/format_helpers.py
asyncio/futures.py
asyncio/graph.py
asyncio/locks.py
asyncio/log.py
asyncio/mixins.py
asyncio/proactor_events.py
asyncio/protocols.py
asyncio/threads.py
asyncio/trsock.py
compression/__init__.py
compression/_common/__init__.py
compression/bz2.py
compression/gzip.py
compression/lzma.py
compression/zlib.py
concurrent/__init__.py
contextvars.py
ctypes/macholib/__init__.py
curses/panel.py
datetime.py
dbm/gnu.py
dbm/ndbm.py
email/mime/__init__.py
ensurepip/__main__.py
pydoc_data/__init__.py
site-packages/README.txt
site-packages/pip-26.2.2.dist-info/entry_points.txt
site-packages/pip/_internal/operations/__init__.py
site-packages/pip/_internal/operations/build/__init__.py
site-packages/pip/_internal/resolution/__init__.py
site-packages/pip/_internal/resolution/legacy/__init__.py
site-packages/pip/_internal/resolution/resolvelib/__init__.py
site-packages/pip/_internal/utils/__init__.py
site-packages/pip/_vendor/certifi/tests/__init__.py
site-packages/pip/_vendor/urllib3/contrib/__init__.py
urllib/__init__.py
```

## Analysis configuration

Only the analysis block and limits matter for this experiment (no key values; the credential is referenced by environment name):

```json
{
  "analysis": {
    "generation": {
      "backend": "compatible",
      "base_url": "https://api.subq.ai/v1",
      "model": "subq-savant-1.4",
      "key_env": "SUBQ_API_KEY",
      "max_call_microusd": 200000,
      "max_output_tokens": 8192,
      "reasoning_effort": "low"
    },
    "max_input_bytes": 1300000,
    "max_output_tokens": 128000,
    "timeout_seconds": 1800,
    "budget_guidance": true
  },
  "limits": {"max_calls": 8, "max_spend_microusd": 500000, "rate_retries": 0, "timeout_seconds": 90, "batch_items": 6}
}
```

## Commands

```text
export SUBQ_API_KEY=...          # owner's credential; never committed
cargo build --release --locked
# XL arm: one request per run over both roots
evidence-distill batch --live xl-128k.json OUT_XL WORKSPACE_GGML WORKSPACE_CPY
# map-reduce arm: 17 maps then one streamed reduce
python mr-baseline.py 8 128000
```

`OUT_XL` must be a fresh, empty output directory. Runs were serial; concurrent long Savant requests produced timeouts and dropped connections in this experiment.

## Scoring

```text
python -B score-retained.py
python -B offline-finding-index.py
```

- `score-retained.py` performs the first-pass citation check for both arms: resolve the workspace and the admitted relative pathname, validate 1-based ranges, and require a nonempty normalized literal quote at every chain-hop origin and on both audit anchors. Recorded results: **XL 29/29** retained; **MR 39/42 raw** (26/28 chains, 13/14 audits - three rows failed and are not scored as accepted).
- `offline-finding-index.py` builds the semantic inventory: rows are collapsed when they describe the same specific defect or dependency route (not the same file or label), giving **21** distinct XL units.
- Inspect `structural-check-after-reduce.json` and `offline-finding-index.json` for the check results, explicit edge lookups and source paths. No provider calls or raw receipt modifications are made by scoring.

## Verified dependency chain excerpt

The strongest XL-only finding, verified by local source read-back of the admitted bytes (relative paths within the CPython tree; line ranges as reported and checked):

```text
_collections_abc.py:35   import abc
abc.py:84-89             imports _py_abc only when the _abc import fails
_py_abc.py:1             from _weakrefset import WeakSet
```

Reported independently in four XL executions. Consequence: a concrete fallback breakage risk if `_weakrefset` is omitted. It is **not** evidence of ordinary Windows startup failure.

A second verified route (partial map-reduce coverage):

```text
asyncio/__init__.py:8    imports base_events
base_events.py:40,42     imports events and futures
base_events.py:460      constructs futures.Future
```

Map-reduce covered the downstream constants graph but neither raw maps nor its reduce specified the `__init__ -> base_events` ingress or the `base_events -> events/futures` edges.

## What cannot be reproduced exactly

- **Corpus bytes.** Historical map receipts carry no request hashes; the current read-back differs from the receipt by 40 bytes; exact past shard admission is not certified.
- **The llama.cpp pin.** The commit was not recorded.
- **Model output.** Sampling is non-deterministic; the six retained XL reports cannot be regenerated exactly.
- **XL rejection rate.** Raw XL rejects were not retained, so rejection rates cannot be compared across arms.
- **Map-reduce variance.** Only one reduce run exists (streamed), so its variance is unmeasured.
- **Provider cost.** Billing for the runs is unknown; unknown charges are not zero.

## Method and limits

- The finding units are a controller adjudication, hand-classified - not a blinded annotation, gold-set recall estimate, or apples-to-apples rejection comparison.
- The token budget was not equal: 128k was a per-call cap; XL used low reasoning effort and budget guidance, map-reduce requested neither explicit control, and only its reduce streamed.
- Summed successful-call time is not experiment wall time and excludes retries, aborted requests, backoff and pauses.
- Exact-anchor matches between the original four XL reports and map-reduce were zero; semantic matches are nonzero.
- These findings are evidence about this corpus and this map/reduce design. No result authorizes retirement.
