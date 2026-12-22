# KRONOS local security research

KRONOS is a local security-intelligence and assessment harness. It combines a
provenance-preserving archive, SQLite FTS5 retrieval, evidence ingestion, and
local Ollama inference. It does not run scans or execute model-generated
commands.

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

Exact CVE, CWE and ATT&CK identifiers use the existing identifier table.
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

The archive's own operation and provenance guidance is in
[archive/README.md](archive/README.md).

## Persistent local knowledge wiki

The Markdown wiki is a persistent navigation and synthesis layer alongside
RAG. Source-record pages retain normalized source text and provenance; optional
Ollama synthesis is written to separate pages with citations. Neither layer
rewrites the immutable archive. The wiki lives in its own local Git repository
at `wiki/` (the project root itself need not be a Git repository).

```sh
python3 -m pentest_ai wiki init
python3 -m pentest_ai wiki status
python3 -m pentest_ai wiki ingest --source cwe --limit 20
python3 -m pentest_ai wiki ingest --ids CWE-89 T1059.001
python3 -m pentest_ai wiki ingest --file research.md --url https://example.org/source
python3 -m pentest_ai wiki query "Compare CWE-89 with OWASP SQL injection prevention"
python3 -m pentest_ai wiki lint
```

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
append to `wiki/log.md`. The CLI commits only files changed by that operation
to the wiki-local Git history. See [wiki/AGENTS.md](wiki/AGENTS.md) for page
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
