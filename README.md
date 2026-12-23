# KRONOS local security research

KRONOS is a local security-intelligence and penetration-testing harness. It
combines a provenance-preserving archive, SQLite FTS5 retrieval, evidence
ingestion, local Ollama inference, and a native tool runtime. Its goal is to
conduct authorized vulnerability testing through registered, scope-enforced
adapters; it never executes model-generated shell commands. The current web
profile performs passive configuration checks. Active vulnerability tests are
not implemented yet and remain disabled by default.

## Requirements

- Python 3.11 or newer (standard library only).
- SQLite built with FTS5 support.
- Ollama running locally at `http://127.0.0.1:11434` for model-backed commands.
- At least one configured Ollama model pulled locally. The general default is
  `qwen3.5:4b`.

Check the model service and installed models with:

```sh
python3 -m pentest_ai models
```

Use `models/pull-models.sh` to pull the configured upstream models. If the
Foundation-Sec GGUF and [Modelfile](models/foundation-sec/Modelfile) are
present, the script also creates the configured local `foundation-sec:1.1`
Ollama model. The GGUF remains local model data and is not tracked.

Configured roles and context sizes are in [config/models.json](config/models.json).
General and security roles use 2,048-token contexts by default for the local
16 GB machine. Coding and reasoning use 4,096. General, coding, baseline and
security roles disable model thinking; reasoning enables it. Each request
selects one model, requests JSON mode, returns Ollama timing/token metrics, and
sets a one-minute idle lifetime so unused large models can be unloaded.

## Commands

```sh
python3 -m pentest_ai ask "Explain SQL injection prevention"
python3 -m pentest_ai research "WebSocket origin validation" --source owasp
python3 -m pentest_ai explain CWE-89
python3 -m pentest_ai ask "Review these observations" --evidence-file evidence.json
python3 -m pentest_ai ingest evidence.xml
python3 -m pentest_ai analyze evidence.xml --target 192.0.2.10
```

`ask`, `research`, and `explain` call local retrieval and inference. They accept
`--role`, `--source`, `--domain`, `--phrase`, `--limit`, `--context-tokens`,
`--evidence-file`, `--json`, and `--save`. JSON mode includes both the
retrieval trace and the exact sources supplied to the model. `--save` writes a
full JSON report under `reports/`. The existing `models`, `ingest`, and
scope-checked `analyze` commands remain available.

`analyze` requires the target to be authorized in `config/scope.json`.
Authorization defaults to `UNCONFIGURED`, active testing is disabled, and
KRONOS itself performs no active testing.

## Retrieval and context

Exact CVE, CWE, ATT&CK, CAPEC and supported related identifiers use the existing
identifier table, including when they appear inside a question. Exact matches
are retrieved ahead of ordinary keyword matches.
Other queries use FTS5 AND matching, with question prefixes such as “Explain”
removed. A small explicit terminology map runs alternatives independently;
when those return no records, fallback searches a few longer literal terms.
Source and ATT&CK domain filters apply in SQLite. Deprecated and revoked
ATT&CK objects remain stored but are excluded by default. BM25 still weights
title text more heavily than body text.

Retrieved documents are deduplicated by document ID, source path and domain.
The context selector chooses query-relevant sentences, accounts for a
conservative character-based token estimate, and records included and omitted
documents. User-supplied assessment evidence gets context priority and may be
truncated to fit; the trace marks this. The estimate is not an exact tokenizer,
so a model can still reject a context that exceeds its actual tokenization.

## Evidence and citations

The model receives archive citations identified by archived `doc_id`, source,
domain, path and SHA-256. When domains share the same `doc_id`, a short source
hash suffix disambiguates the citation. User evidence uses `user:<sha256>` and is clearly
separated from archive intelligence. Responses use JSON with a summary, claims,
uncertainties and claim fields for classification, supporting evidence,
confidence, impact, remediation, and nullable CVSS.

Claim classifications are `Observed`, `Verified reference`, `Inferred`, and
`Unverified`. The response parser replaces free-form model summary text with a
neutral claim count, removes citations that were not supplied, and downgrades
claims without valid citations to `Unverified`. `Observed` requires
a user-evidence citation; `Verified reference` requires an archive citation.
Incomplete or structurally invalid CVSS values are removed. Citation existence
is validated, but KRONOS cannot prove semantic entailment: review model claims
and evidence excerpts before relying on them. Missing data remains an explicit
uncertainty, not a confirmed vulnerability.

## Tests and benchmarks

Run deterministic tests without Ollama:

```sh
python3 -m unittest discover -s tests -v
```

Run the genuine local inference test when Ollama is available:

```sh
KRONOS_LIVE_OLLAMA=1 python3 -m unittest tests.test_rag_pipeline.OllamaLiveIntegrationTest -v
```

Reproduce the retrieval-only baseline with:

```sh
python3 -m benchmarks.retrieval.evaluate
```

That command writes `benchmarks/retrieval/latest-results.json` and
`latest-report.md` from the fixed query set. It leaves
`baseline-results.json` and `baseline-report.md` untouched and does not alter
the retrieval ranker or index. The RAG query expansion and fallback layer
sits above that baseline search API.

## Troubleshooting and limitations

- `models` reports the configured endpoint and installed models. Start Ollama
  locally if the endpoint is unavailable.
- A missing model gives its configured role and a suggested `ollama pull`
  command. Role fallback uses the configured default only when that model is
  installed, and the selected model name is returned in every response.
- NVD coverage is limited to records in the archived feeds. An exact CVE miss
  can mean the archive does not contain it.
- SQLite FTS5 and controlled expansions remain lexical. They can miss
  paraphrases, and fallback terms can retrieve broad matches.
- Local inference latency varies by model and hardware. The tested Qwen 4B
  model took about 140 seconds for a full RAG response on this machine; the
  tiny JSON connectivity test completed in about four seconds.
- Ollama inference failures, malformed model JSON, and citation validation
  issues are surfaced. They are not silently converted into a success.

Evidence-assisted `analyze` derives bounded archive queries from evidence
services, products and identifiers. It checks Nmap evidence hosts against the
declared assessment target and scope. Product-name matches remain unverified
until version and configuration applicability are established.

The archive's own operation and provenance guidance is in
[archive/README.md](archive/README.md).

## Native harness and local lab workflow

KRONOS owns sessions, model routing, registered tools, scope checks, approvals,
events and evidence. The `web_baseline` profile selects tools from the target
URL: HTTP targets get response-header and CORS checks; HTTPS targets also get
verified TLS certificate and protocol inspection. Header and CORS checks each
send one `HEAD` or `OPTIONS` request, do not follow redirects, and use a
five-second timeout. The report may flag missing headers or risky CORS patterns
as `Inferred`; it does not claim exploitability. Network execution has one
concurrent request and a persistent per-target rate limit. The local archive
search tool is also available to the runtime. See
[the harness contract](docs/V2_HARNESS_SPEC.md).

The `web_active_safe` profile adds a bounded reflected-input check: it sends one
GET request with a unique inert query marker and examines at most 128 KiB of the
response body. A reflection is an inferred lead, not proof of XSS. This profile
is available only when the authorized scope sets `active_testing_enabled` to
`true`; discovery reports policy status before any profile tool runs. More
intrusive registered checks require a matching one-time operator approval.

Scope remains disabled in `config/scope.json`. For a deliberately local lab,
copy `config/lab-scope.example.json` to a separate file, review its assessment
ID and ports, then run:

```sh
cp config/lab-scope.example.json config/local-lab-scope.json
python3 -m harness --scope config/local-lab-scope.json \
  --assessment-id local-lab-assessment --target localhost \
  --url http://localhost:8080 --profile web_active_safe --model-analysis --role general
```

The command requires the selected local service to be running and in scope. To
run the active safe profile, explicitly enable `active_testing_enabled` in the
reviewed local scope. `--model-analysis` sends the collected evidence to the
configured local Ollama model for advisory analysis; the selected `--role`
chooses the model (for example, `general` or `security`). KRONOS records model
and provider details in the report and keeps model analysis separate from
observations and inferred findings. Ollama must be running and the configured
model must be installed. The workflow records responses as content-addressed
evidence and writes Markdown and JSON reports under `reports/`. Intrusive operations require active testing and an
explicit one-time approval. Registered local tools are selected by URL scheme
and preflighted against scope; this is not arbitrary shell or external binary
discovery.

To collect and prepare archive snapshots before building the local index, run:

```sh
python3 archive/collect.py --all
python3 archive/validate.py
python3 archive/prepare.py
python3 archive/normalize.py
python3 archive/build_index.py
```

Recent and modified NVD feeds are snapshots. Re-collecting them can change
archive hashes and Wiki counts; it does not reproduce an earlier corpus unless
the original snapshots are retained.

## Persistent local knowledge wiki

The Markdown wiki is a persistent navigation and synthesis layer alongside
RAG. Source-record pages retain normalized source text and provenance; optional
Ollama synthesis is written to separate pages with citations. Neither layer
rewrites the immutable archive. In this checkout, `wiki/` is tracked by the
main project repository; it is not an independent Git repository.

```sh
python3 -m pentest_ai wiki status
python3 -m pentest_ai wiki ingest --source cwe --limit 20
python3 -m pentest_ai wiki ingest --ids CWE-89 T1059.001
python3 -m pentest_ai wiki ingest --file research.md --url https://example.org/source
python3 -m pentest_ai wiki query "Compare CWE-89 with OWASP SQL injection prevention"
python3 -m pentest_ai wiki lint
```

Existing Wiki pages can be queried and updated without Git initialization. In
this checkout, `wiki init` refuses to treat the parent project repository as a
Wiki-local repository. If the Wiki root is not its own Git repository, normal
ingestion saves page and state changes but warns that it did not commit them;
it will not commit Wiki files to the parent repository. The CLI currently uses
the project `wiki/` path and has no external Wiki-root option. Independent
history can be initialized only when that path is not inside another Git
repository.

Ingestion is bounded and resumable. A regular invocation advances per-source
rowid checkpoints; repeat it to continue. `--refresh` rescans a source for
changed hashes. `--ids` selects exact document or mapped identifiers. The
default operation is deterministic and does not call a model. Opt into a small
source-specific synthesis batch with `--synthesize --limit 4 --batch-size 4`;
one command can send no more than five records to Ollama. User materials are
copied as verbatim source facts with a SHA-256, source path, optional URL, and
timestamp. Supported formats are Markdown, text, JSON, and YAML.

Wiki queries read `wiki/index.md`, rank local pages lexically, and pass selected
pages together with the existing FTS5 archive retrieval to the same Ollama RAG
workflow. The context trace gives separate `wiki:<path>#<hash>` and archive
citations. `Verified reference` claims still require an archive record or a
deterministic source-record wiki page. A synthesis page alone does not verify a
fact. The lexical wiki selector is intentionally small and can miss synonyms;
archive query expansion remains available in the same request.

`wiki lint` performs deterministic link, index, provenance, source-hash,
duplicate, orphan, supersession, and unresolved cross-reference checks.
`wiki lint --llm` makes a bounded advisory pass and never edits pages. Each
replaced page gets a content-hash snapshot under `wiki/.history/`; operations
append to `wiki/log.md`. When the Wiki has an independent repository, the CLI
commits only files changed by that operation there. See [wiki/AGENTS.md](wiki/AGENTS.md) for page
templates, trust rules, source-specific behavior, and maintenance guidance.

For a concrete source-to-wiki trace, [the CWE-89 page](wiki/weaknesses/CWE-89.md)
identifies its CWE 5.1 snapshot path, collection timestamp, normalized record
ID, and SHA-256, then links back to the archived XML snapshot. The other
examples are [SQL injection prevention](wiki/concepts/SQL_Injection_Prevention_Cheat_Sheet.md)
and the [PowerShell technique](wiki/techniques/T1059.001-enterprise-attack.md).
The one-record local Ollama synthesis example is [SQL Injection Vulnerability](wiki/concepts/sql-injection-vulnerability-synthesis-a1aec06ab5a9.md);
its frontmatter records the model metrics and source hash. A source review
moved one unsupported static-analysis statement into the page's unverified
section. Synthesis citations are checked, but semantic entailment is not
automatically proven, so review every generated claim.

`wiki status` reports mirrored archive-record counts and percentages by source
and page type. Repeating a bounded `wiki ingest --source all --limit 20`
advances its rowid checkpoints. The answer-quality harness compares raw-source,
wiki-only, combined, and evidence-assisted context. Use its default command to
invoke local Ollama; `--context-only` reproduces evidence coverage without
model inference. See [the benchmark report](benchmarks/answer_quality/report.md)
and [case labels](benchmarks/answer_quality/cases.jsonl). Semantic answer scores
remain human-reviewed rubric fields; identifier checks alone do not establish
that a cited source entails a claim.

The native runtime uses Ollama and does not depend on OpenCode. An OpenCode SDK
adapter is not implemented yet.
