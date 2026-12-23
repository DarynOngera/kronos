# KRONOS V2 Repository Audit

Audit date: 2026-12-22  
Reviewed commit: `8b32e9fd2b223543f3fcb56dd315ec73de84d164`  
Branch: `main`  
Working tree at audit start: clean

## Executive summary

This checkout is a functioning Python security research platform with SQLite FTS5 retrieval, citation-aware RAG, local Ollama inference, evidence ingestion, scope-gated analysis, and a substantial Markdown Wiki. The normalized archive currently contains 43,044 records. The deterministic suite passes (65 tests, one skipped), and the retrieval benchmark reproduces the handoff baseline exactly.

The codebase does not yet implement the autonomous harness or controlled active-testing architecture described for V2. Several correctness issues remain in retrieval, evidence analysis and scope enforcement. Benchmarks, including their datasets and frozen baseline, exist in the working directory but are all ignored by Git. The Wiki is currently tracked inside the main repository, despite the README describing it as its own Git repository; its Git helper can discover the parent repository.

No changes to implementation code were made during this audit. The retrieval benchmark command writes ignored `latest-results.json` and `latest-report.md` outputs, as described in the README.

## 1. Repository and project structure

Top-level application areas:

| Area | Contents |
|---|---|
| `archive/` | Collection, validation, preparation, normalization, index build and FTS5 search |
| `core/` | Retrieval traces, evidence ingestion, Ollama client, scope guard and Wiki implementation |
| `workflows/` | RAG, evidence analysis and Wiki workflows |
| `pentest_ai/` | CLI entry point |
| `config/` | Model and assessment-scope JSON configuration |
| `models/` | Model pull script and local Foundation-Sec Modelfile/artifact |
| `tests/` | Unit and integration-gated coverage for search, RAG, Wiki and answer quality |
| `benchmarks/` | Retrieval and answer-quality datasets, evaluators, reports and result files (ignored by Git) |
| `wiki/` | Large generated/persistent knowledge base and operating specification |

The local archive includes `archive/normalized/stats.json` with 43,044 documents and an SQLite index at `archive/index/kronos.db`. Those runtime data paths are ignored and are not part of the tracked checkout. No `harness/`, `tools/`, or OpenCode integration exists. No CI workflow is present.

## 2. Git state, history and ignored data

- `HEAD` is `8b32e9f` (`Initial KRONOS research platform`), matching the reviewed commit in the handoff.
- The main working tree was clean at the start of the audit.
- The only visible Git commit is the initial platform commit; the handoff's fixes applied to a separate copy are not present as later commits here.
- The `.gitignore` contains duplicate archive and database blocks. It ignores the entire `benchmarks/`, `evidence/`, `logs/`, and `models/foundation-sec/` directories. Thus benchmark source, datasets, frozen baselines and reports are untracked and absent from a clean clone. The archive data and local model artifact are local-only.
- The Wiki's Markdown pages and state are tracked by the main repository. `git -C wiki rev-parse --show-toplevel` resolves to the project root, and `wiki/` has no independent `.git` repository in this checkout. Git calls from Wiki code can therefore affect the parent repository.

## 3. Review of the 12 correctness and stability recommendations

Statuses below describe this checkout only.

| # | Recommendation | Status | Evidence and consequence |
|---:|---|---|---|
| 1 | Embedded identifier retrieval | Outstanding | `core/retrieval.py` passes the whole processed query to exact lookup only when `IDENTIFIER_PATTERN.fullmatch()` succeeds. Identifiers inside prose are not separately retrieved; multiple IDs are unsupported. Existing search tests cover exact standalone IDs, not embedded IDs. |
| 2 | Evidence-driven analysis | Outstanding | `workflows/analyze.py` builds a fixed instruction question and calls RAG with that text. It does not derive queries from evidence observations. `run_rag` accepts a query string and performs retrieval itself; no merged multi-query trace interface exists. Nmap parsing extracts ports and service metadata, but that data is not used to construct retrieval queries. |
| 3 | Benchmark restoration | Outstanding | Benchmark files exist locally but `.gitignore` ignores all of `benchmarks/`; `git ls-files benchmarks` is empty. A clean checkout cannot import/run the benchmark package or preserve its labels and baseline. No CI workflow runs the required unit and benchmark commands. |
| 4 | Setup documentation and missing-index behavior | Partial | README covers current commands, tests and retrieval benchmarking, and `archive/search.py` gives a clear missing-index error. However, `core/retrieval.py` has no explicit preflight index check, and README does not document the complete collection/validation/preparation/normalization/index pipeline from the handoff. Archive collection and resume/error behavior also need correction (see #10). |
| 5 | Wiki Git isolation | Outstanding | Wiki content is tracked by the project root; `wiki/` is not an independent repository. `initialize()` runs `git rev-parse` and initializes only if Git cannot resolve a repository, so it accepts the parent repository. `_git_commit()` has no root identity check. Ordinary Wiki ingestion can call this helper and stage paths in the parent checkout. Existing pages/history must be preserved during any migration. |
| 6 | Excluded CIDR enforcement | Outstanding | `core/scope_guard.py` checks exact excluded strings, then allowed IP networks. It does not parse exclusions as IP/CIDR or ensure exclusions override a containing allow network. Invalid configured networks can raise during authorization rather than failing safely at configuration load. |
| 7 | Evidence host validation | Outstanding | `workflows/analyze.py` authorizes only the CLI target. `core/evidence.py` parses Nmap IP addresses but not hostnames and does not compare evidence hosts to the declared target or call scope validation for each host. Out-of-scope evidence can be analyzed without explicit rejection/quarantine. |
| 8 | Prompt budgeting | Partial | RAG has a character-based token estimate and context-size settings per model role. It reserves a fixed 600 tokens and subtracts output reserve, but does not calculate overhead from the actual assembled prompt/system message or account for all future tool/history content. The estimate is not model-tokenizer based. |
| 9 | Model registry alignment | Outstanding | `config/models.json` configures `foundation-sec:1.1`, while `models/pull-models.sh` pulls `dr-ry/foundation-sec-8b-instruct-chat-GGUF`. The baseline role is configured as `qwen2.5:7b` but omitted from the pull script. Role resolution/fallback is implemented in `core/ollama_client.py`; model capability metadata and structured-tool-call verification do not exist. The installed local model list was not independently verified as part of this audit. |
| 10 | Error propagation and safe archive operations | Outstanding | `archive/validate.py` prints failures but `check()` swallows them and the module-level checks do not exit nonzero. `archive/collect.py` reports success as `see output` for its `dict_items` selection. `archive/prepare.py` extracts directly into staging destinations and skips any destination that already exists, allowing partial output to look complete after interruption. `core/evidence.py` does not normalize XML parse errors and does not validate the root element as `nmaprun`. |
| 11 | Synthesis supersession | Outstanding | Wiki synthesis keys are currently `v2:{source}:{source_hash_key}` in `core/wiki.py`; source content changes can create a new key and page without locating and marking the older page as superseded. Existing `v2:` migration behavior is not implemented. |
| 12 | Scale preparation | Outstanding | There is no persistent session/task state, bounded agent loop, provider/model capability registry, event stream, execution scheduler or controlled adapter layer. Existing retrieval and corpus processing are bounded for current use, but do not provide the V2 runtime's resource, recovery and concurrency controls. |

## 4. Existing tests and benchmark baseline

Commands run:

```text
python3 -m unittest discover -s tests
Ran 65 tests in 1.992s
OK (skipped=1)

python3 -m benchmarks.retrieval.evaluate
evaluated_queries: 38
coverage_missing_queries: 2
recall_at_5: 0.6447368421052632
recall_at_10: 0.6973684210526315
mrr: 0.5848997493734336
precision_at_5: 0.14210526315789473
exact_identifier_accuracy: 1.0 (12/12)
```

The measured retrieval metrics match the handoff's frozen baseline. This validates this local corpus/index run only. It does not establish performance on a clean checkout, other archive snapshots, or live Ollama inference. One test was skipped; the suite output did not identify it in the summary. Benchmark source and expected data must be made trackable before clean-checkout reproducibility is claimed.

## 5. Model configuration and Ollama integration

`core/ollama_client.py` is a direct Ollama HTTP client. It lists installed tags, chooses a model by role with configured-default fallback, sends chat requests, supports JSON mode, and returns model and timing/token metrics. Ollama is already a first-class provider for the current RAG path; no provider abstraction exists.

The registry is role-based (`general`, `coding`, `reasoning`, `baseline`, `security`) and stores context sizes and thinking flags. It has no per-model capability, resource, structured-output or tool-call metadata. The pull script mismatch and missing baseline pull are listed in #9. The Foundation-Sec directory contains a local Modelfile and GGUF artifact, but the configured name/pull script alignment remains unverified.

## 6. Scope enforcement and evidence behavior

Scope is loaded once from `config/scope.json`. The checked-in configuration is `UNCONFIGURED`, has no targets or network/domain allowances, and keeps `active_testing_enabled` false. `require_authorized_target()` is used by `analyze`, so its declared target is gated. The guard currently has no assessment identity, authorization-record model, DNS resolution checks, port/protocol restrictions, profiles, impact levels, approvals, rate/concurrency limits, cancellation or audit events. No security-tool execution adapters are present.

Evidence ingestion stores a SHA-256-addressed JSON artifact under `evidence/inbox/`. Nmap observations include address, port, state, service, product and version. JSON and text are accepted, but the common analyzer does not derive research from those observations or bind all referenced hosts to the authorized assessment target. Original artifact preservation exists in a basic form, but there is no unified assessment evidence record or immutable execution audit model.

## 7. Wiki persistence and Git behavior

The Wiki implementation has meaningful provenance, page history, linting, state and bounded synthesis support. Its operating specification says generated changes are committed in a Wiki Git repository, and README states the Wiki lives in its own local repository. Actual state contradicts those claims: all Wiki files are tracked in the parent repository and `git -C wiki` resolves to the parent root.

`_git_commit()` stages relative paths and commits with `--only`, but lacks a check that the resolved repository root equals the configured Wiki root. `initialize()` treats any discoverable parent repository as sufficient. Before changing tracking or introducing a nested repository, inventory the existing tracked pages, `.history/`, `.state.json`, source metadata and local edits; preserve them and define the desired storage policy. No automatic deletion or untracking should occur as part of a routine fix.

## 8. Architectural gaps relative to V2

The current application has a useful knowledge path but not the shared harness boundary described by the handoff:

- No persistent conversation/assessment session manager or resumable task state.
- No native planner/executor loop or typed tool registry.
- No independent policy service through which every execution adapter must pass.
- No approvals, cancellation, immutable event/audit stream or controlled security adapters.
- No common provider interface or capability-driven model router.
- No claim/evidence store that unifies all collection methods and assessments.
- No report-generation workflow with a reproducible tool/model manifest.
- No OpenCode adapter. This is appropriate at this stage; it must remain optional and sit behind KRONOS-owned sessions, policy and evidence interfaces.

Current command behavior is research and evidence analysis, not active testing. The disabled scope defaults are appropriate to preserve while scope enforcement is strengthened.

## 9. Recommended implementation order and dependencies

### Stage A — Close correctness risks in the existing path

1. Fix exact embedded/multiple identifier retrieval and add tests. This is isolated to retrieval and provides a clear regression boundary.
2. Establish a retrieval-trace merge contract, then derive evidence queries and preserve per-result query provenance. Add host extraction/normalization and target validation before allowing evidence-derived analysis.
3. Fix scope exclusion parsing and precedence, then reject invalid scope configuration safely. The same policy interface should become the future execution boundary.
4. Restore benchmark source, datasets and frozen baseline to Git; narrow ignore rules and add CI only after a clean-checkout command path is reproducible.
5. Fix archive/evidence failure propagation, atomic preparation and resume semantics; add the documented archive pipeline and explicit missing-index checks.
6. Resolve Wiki repository policy and guard Git root identity before any Git tracking migration. Preserve current pages/history and avoid automatic untracking.
7. Complete prompt budget accounting, reconcile the model registry/pull script and implement stable synthesis identity/supersession.
8. Re-run regression tests and retrieval benchmark against the unchanged frozen baseline. Treat the existing baseline as a gate, not a target to rewrite.

### Stage B — Specify shared harness contracts

Document sessions and assessment identity, provider and model metadata, context assembly, typed tool schema, planning/execution lifecycle, policy checks, approvals, event contracts, persistence/recovery and the optional OpenCode adapter boundary. Derive contracts from the stabilized Python interfaces; avoid speculative framework dependencies.

### Stage C — Build the native harness incrementally

Implement state/events, provider registry and model routing, context/session management, tool registry and executor, then bounded planning and cancellation. Integrate existing Ollama and retrieval interfaces while keeping existing CLI commands working. Add OpenCode only after the same KRONOS-owned tool and policy contracts are exercised by the native runtime.

### Stage D — Add authorized lab assessment workflows

Implement assessment authorization and policy enforcement before reconnaissance adapters. Start with passive/low-impact checks against a local vulnerable lab, approval-gate intrusive profiles, preserve raw evidence, validate findings against evidence, and generate reproducible reports.

## 10. Limitations of this audit

- Live Ollama inference and installed model names were not tested.
- No real corpus refresh or clean-clone benchmark was performed; the current index and benchmark files are local ignored artifacts.
- No implementation was modified beyond this audit document.
- Benchmark evaluation rewrites the ignored `benchmarks/retrieval/latest-results.json` and `latest-report.md` outputs. Frozen baseline files were not targeted by that command.

## 11. Stage A implementation update

Following the audit, Stage A changes were implemented in the existing Python path:

- Retrieval now extracts CVE, CWE, ATT&CK, CAPEC and related IDs from prose, searches each exact ID independently, prioritizes those results, deduplicates them, and errors clearly when the index is missing.
- Evidence analysis derives bounded queries from open Nmap services/products and identifiers, merges retrieval traces while retaining each result's matched query, and reports when no archive context was retrieved. Nmap XML now validates its root and preserves hostnames and script output. Evidence hosts are checked against the declared target and scope.
- Scope exclusions now support exact host/IP entries and IPv4/IPv6 CIDRs with exclusion precedence. Malformed network configuration fails closed.
- Archive validation returns a nonzero exit status on failures; collection success counts are correct; preparation publishes staged extractions atomically and records final paths; XML errors are normalized.
- Wiki Git initialization and commits verify the Wiki is its own repository. Synthesis identity is based on source and sorted document IDs; content hashes trigger a new page and mark the former page superseded.
- Prompt context budgeting now reserves measured prompt/system overhead plus output capacity. Ollama fallback emits a warning. The model pull script includes the baseline model and creates the configured local Foundation-Sec tag from its Modelfile when its local GGUF exists.
- README documents the archive pipeline and snapshot behavior. Benchmark data/source/baseline files are now staged for tracking, while generated latest reports and run logs remain ignored.

Validation after these changes: `python3 -m unittest discover -s tests` passed 81 tests with one skipped; the retrieval benchmark still matches the frozen baseline (Recall@5 0.6447, Recall@10 0.6974, MRR 0.5849, Precision@5 0.1421, exact IDs 12/12). `git diff --check` passed. The current checkout still requires an operator review of the tracked Wiki storage policy before any migration to an independent Wiki repository; no Wiki content or history was moved or removed.

## 12. Stages B–D implementation update

The harness contract is in [V2_HARNESS_SPEC.md](V2_HARNESS_SPEC.md). A native Python package now provides SQLite-backed sessions/messages/tasks, bounded context assembly, model routing metadata, an Ollama provider adapter, registered input/output-schema-validated tools, a separate policy service, one-time approval records, append-only events, evidence storage, and cross-process concurrency leases plus persistent per-target rate limits.

The first end-to-end assessment workflow selects passive checks from the target URL scheme: HTTP headers and CORS for HTTP/HTTPS, plus a verified TLS handshake for HTTPS. Each HTTP adapter makes one request without following redirects and uses a five-second timeout. Results are preserved as structured evidence; missing headers, cookie attributes and reflected credentialed CORS are reported as inferred leads in Markdown/JSON reports. `config/lab-scope.example.json` demonstrates a local-only scope; the live default `config/scope.json` remains unconfigured and active vulnerability testing stays disabled. High/intrusive operations require active testing plus a matching one-time operator approval; the permissive policy applies only to low-impact passive checks after scope validation.

Harness tests cover provider routing, session/task recovery, context bounds, schema rejection, target-based HTTP/HTTPS profile selection, assessment-ID and target policy, DNS exclusion, concurrency/rate limits, one-time approvals and report/evidence wiring. Final validation passed 94 tests with one skipped under `ResourceWarning`-as-error; the retrieval baseline remains Recall@5 0.6447, Recall@10 0.6974, MRR 0.5849, Precision@5 0.1421 and exact identifier accuracy 12/12. The sandbox denied binding a local HTTP server socket, so HTTP adapter responses are mocked in workflow tests; no live lab endpoint or Ollama inference was exercised. The native harness does not yet implement an iterative LLM planner/tool-call loop, OpenCode adapter, active exploit validation, authentication/authorization checks, or cancellable in-flight network operations. These remain later-stage work.
