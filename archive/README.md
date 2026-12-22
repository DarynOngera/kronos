# KRONOS archive retrieval

`search.py` reads the local SQLite/FTS5 index and prints each result with its
original source path and SHA-256 digest. It does not change the archive or the
index.

```sh
python3 archive/search.py 'SQL injection prevention'
python3 archive/search.py 'parameterized query' --source owasp
python3 archive/search.py 'WebSocket security' --phrase --source owasp
python3 archive/search.py T1059.001
python3 archive/search.py T1059 --include-historical
python3 archive/search.py 'WebSocket security' --source owasp --json
```

Local agents should use `--json`. It emits one JSON object on stdout with
`search_type`, `result_count`, and `results`. Each result contains `id`,
`source`, `type`, `domain`, `title`, `source_file`, `source_sha256`, `snippet`,
and numeric `score` (SQLite BM25; lower is a stronger match). This keeps
provenance and ranking metadata available to the caller without parsing
formatted terminal text. Human-readable output remains available without
`--json`.

Identifier-shaped input (CVE, CWE, and ATT&CK IDs, including campaign IDs) uses the identifier mapping
table for exact, case-insensitive lookup. Other input is split into terms and
all terms must match (AND). `--phrase` instead requires the words in order.
Input is converted to quoted FTS5 terms and SQL values are bound parameters;
raw FTS operators and SQL syntax are not accepted from the query. Results use
SQLite BM25 with the title column weighted eight times the body text. This is a
lightweight lexical ranking heuristic, not a semantic relevance score.

Deprecated and revoked ATT&CK records are hidden by default. They remain in
the database and can be searched with `--include-historical`. Some ATT&CK IDs
map to more than one object (for example, a mitigation and a revoked pattern);
exact lookup can therefore return multiple records when historical records
are requested. Results retain each document's domain, source path and hash in
the stored metadata; the CLI displays path and hash.

The normalized corpus currently contains 43,044 documents: NVD 9,877, CWE
1,048, MITRE ATT&CK 31,975, and OWASP 144. NVD coverage is limited to the
archived recent and modified feeds; an exact CVE miss means the CVE is not in
this corpus, not that it does not exist. ATT&CK objects from multiple domains
can share an external ID. The index retains each domain-specific record and
search output displays the domain so matches are distinguishable. For
example, campaign ID `C0016` appears in both enterprise and mobile ATT&CK.
Some IDs also map to different object types within one domain, including
historical objects.

Run retrieval tests with:

```sh
python3 -m unittest discover -s tests -v
```

Run the deterministic retrieval baseline with:

```sh
python3 -m benchmarks.retrieval.evaluate
```

The benchmark reads `benchmarks/retrieval/queries.jsonl`, validates each
document label against the database and stored provenance, then writes
`benchmarks/retrieval/latest-results.json` and `latest-report.md`. The original
baseline is retained in `baseline-results.json` and `baseline-report.md`.
`--dataset`, `--db`, `--results`, and `--report` can override those paths.
Labeled documents are compared by archived `doc_id`; the dataset records
title, source, source path, and SHA-256 for label traceability. Known absent
coverage cases must have no exact identifier mapping and are reported outside
the retrieval metric denominator.

`archive/build_index.py` drops and recreates index tables before rebuilding.
Back up `archive/index/kronos.db` before running it against an existing index.
The retrieval tests create a temporary SQLite database and do not rebuild or
modify the archived index.
