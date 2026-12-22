# KRONOS Wiki Operating Specification

This file is the operating contract for Codex and future local agents. The original archives and normalized source records are authoritative; Markdown pages are derived knowledge and never replace those records.

## Directory and page types

- `vulnerabilities/`: NVD CVE source-record pages.
- `weaknesses/`: CWE weakness source-record pages.
- `techniques/`: ATT&CK attack-pattern pages. Domain-specific pages keep separate filenames.
- `entities/`: ATT&CK groups, software, campaigns, tactics and other objects.
- `relationships/`: ATT&CK relationship records.
- `concepts/`: OWASP guidance, CWE categories/views and LLM synthesis pages.
- `sources/`: source catalog and user-provided research-material pages.
- `analyses/`: saved, cited wiki-query analyses.
- `.history/`: immutable prior wiki-page revisions created before updates.

Source-record frontmatter uses `page_type: source_record`, title, source, doc_id, domain, and a `source_records` array. Each source item must retain `doc_id`, source name, source path, SHA-256, source version, collection snapshot/time, and original URLs when captured. A synthesis page uses `page_type: synthesis`, lists every supporting source record, and names any prior wiki context it used.

## Naming and links

Use stable IDs in filenames: CVE IDs for NVD; CWE IDs for CWE; ATT&CK external IDs plus domain for ATT&CK; stable record IDs for OWASP. User files use a safe title slug plus a digest prefix. Use relative standard Markdown links. Do not use links that leave the repository root. Generated citations identify the exact archived `doc_id`; duplicate IDs receive a source-hash suffix.

## Ingestion and updates

1. Read normalized records read-only. Never rewrite `archive/raw`, `archive/staging`, `archive/normalized`, or the SQLite index.
2. NVD creates one vulnerability page per CVE and links explicit CWE weakness IDs. CWE creates weakness/category/view pages. ATT&CK creates domain-specific technique/entity/relationship pages and links explicit STIX endpoints. OWASP creates concept pages.
3. Deterministic extraction writes source facts and complete provenance. LLM synthesis is optional and bounded to one source-specific batch of at most five records per command. It writes a separate synthesis page; it must not rewrite source facts.
4. State and cursor checkpoints are updated as records are handled. Re-running an unchanged input is idempotent. `--refresh` rechecks existing rows for source-hash changes. Failed or interrupted batches resume from their saved cursor.
5. Before replacing a changed page, copy its old bytes to `.history/<page>/<content-sha256>.md`. Keep superseded synthesis pages and mark their status/links; never silently delete history.
6. Update `index.md`, cross-references and `log.md` after changes. `log.md` is append-only. Generated changes are committed in the wiki Git repository; do not stage unrelated user edits.

## Claims, trust and contradictions

Label every statement as **Source fact**, **Model synthesis**, **Inference**, or **Unverified**. Source facts are copied from normalized records and cite the archived document ID and file. Model synthesis and inference cite all supporting IDs. Never present a summary as source text. If records disagree, retain both claims, cite both provenance chains, add an unresolved conflict note, and do not choose an authority silently. Superseded claims remain accessible with `status: superseded`, `supersedes`, and `superseded_by` where known.

## Staleness and cross-links

Use source SHA-256 and the live index to detect stale or missing records. A changed source hash requires review/update, not silent acceptance. Maintain outgoing links for explicit IDs and ATT&CK relationships. Obsidian derives backlinks from those standard Markdown links. If a target is ingested after its referrer, `wiki ingest --refresh --source <source>` repairs resolvable links. Lint must report unresolved explicit IDs and pages lacking inbound content links.

## Query behavior

Read `index.md` first, then retrieve relevant Markdown pages. Also query original SQLite records when useful or when a wiki page is absent/stale. Prefer original records for precise facts. Cite the wiki page and the original record separately when both contribute. State when sources are missing or stale. The model must not infer that general guidance proves target exposure.

## Lint behavior

Deterministic lint checks links, index coverage, orphan pages, missing provenance, duplicate page identities, source presence/hash staleness, explicit conflict markers, supersession metadata and unresolved cross-references. `wiki lint --llm` may add suggestions from a bounded set of pages; LLM findings are advisory and must not modify pages automatically.

## Logging and version history

Append one timestamped operation entry for init, ingest, query, lint and commit-relevant changes. Never rewrite or rotate `log.md`. Git commits are local to `wiki/`; each successful mutating operation stages only files it changed. Keep the append-only log and Git history consistent with page updates.
