"""Incremental, provenance-first Markdown wiki over KRONOS source records."""

from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import sqlite3
import subprocess
import warnings
from contextlib import closing

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_WIKI = ROOT / "wiki"
SOURCES = ("nvd", "cwe", "mitre-attack", "owasp")
STATE_NAME = ".state.json"
LOG_NAME = "log.md"
INDEX_NAME = "index.md"
DEFAULT_LIMIT = 20
MAX_SYNTHESIS_RECORDS = 5


class WikiError(RuntimeError):
    pass


def utc_now():
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def file_sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _safe_relative(root, path):
    path = Path(path)
    if path.is_absolute() or ".." in path.parts:
        raise WikiError(f"Unsafe wiki-relative path: {path}")
    full = (Path(root) / path).resolve()
    if not full.is_relative_to(Path(root).resolve()):
        raise WikiError(f"Path escapes wiki root: {path}")
    return full


def _atomic_write(path, text):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(text, encoding="utf-8")
    os.replace(temporary, path)


def _state_path(root):
    return Path(root) / STATE_NAME


def load_state(root=DEFAULT_WIKI):
    path = _state_path(root)
    if not path.exists():
        return {"version": 1, "records": {}, "pages": {}, "source_cursors": {},
                "doc_pages": {}, "external_pages": {}, "references_to": {},
                "synthesis": {}}
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise WikiError(f"Cannot read wiki state {path}: {exc}") from exc
    for key, default in (("records", {}), ("pages", {}), ("source_cursors", {}),
                         ("doc_pages", {}), ("external_pages", {}),
                         ("references_to", {}), ("synthesis", {})):
        state.setdefault(key, default)
    return state


def _write_state(root, state):
    _atomic_write(_state_path(root), json.dumps(state, indent=2, ensure_ascii=False) + "\n")


def _frontmatter(metadata):
    lines = ["---"]
    for key, value in metadata.items():
        lines.append(f"{key}: {json.dumps(value, ensure_ascii=False)}")
    lines.extend(["---", ""])
    return "\n".join(lines)


def parse_frontmatter(text):
    if not text.startswith("---\n"):
        return {}, text
    end = text.find("\n---\n", 4)
    if end < 0:
        return {}, text
    metadata = {}
    for line in text[4:end].splitlines():
        if ":" not in line:
            continue
        key, raw = line.split(":", 1)
        try:
            metadata[key.strip()] = json.loads(raw.strip())
        except json.JSONDecodeError:
            metadata[key.strip()] = raw.strip().strip("\"'")
    return metadata, text[end + 5:]


def _strict_frontmatter(text):
    """Parse KRONOS frontmatter while reporting malformed or duplicate keys."""
    errors = []
    if not text.startswith("---\n"):
        return {}, text, ["missing frontmatter opener"]
    end = text.find("\n---\n", 4)
    if end < 0:
        return {}, text, ["missing frontmatter closer"]
    metadata = {}
    for number, line in enumerate(text[4:end].splitlines(), 1):
        if not line.strip() or ":" not in line:
            errors.append(f"line {number}: expected key: JSON-value")
            continue
        key, raw = line.split(":", 1)
        key = key.strip()
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]*", key):
            errors.append(f"line {number}: invalid key {key!r}")
            continue
        if key in metadata:
            errors.append(f"line {number}: duplicate key {key!r}")
            continue
        try:
            metadata[key] = json.loads(raw.strip())
        except json.JSONDecodeError:
            value = raw.strip()
            if value.startswith(("[", "{", "\"", "'")):
                errors.append(f"line {number}: invalid value for {key!r}")
            else:
                metadata[key] = value
    return metadata, text[end + 5:], errors


def _slug(value):
    value = re.sub(r"[^A-Za-z0-9._-]+", "-", value.strip()).strip("-._")
    return value[:100] or "untitled"


def _display_title(source, doc_id, title, record):
    candidate = record.get("name") or title or doc_id
    if not isinstance(candidate, str):
        candidate = str(candidate)
    candidate = re.sub(r"<[^>]*>", " ", candidate)
    candidate = re.sub(r"\[[^\]]*\]\([^)]*\)", " ", candidate)
    candidate = re.sub(r"\s+", " ", candidate).strip()
    if not candidate or len(candidate) > 160:
        candidate = doc_id
    return candidate


def _source_version(source_file, record):
    text = " ".join([source_file, str(record.get("source_version", ""))])
    match = re.search(r"(?:v|attack-stix-data-)(\d+(?:\.\d+)+)", text, flags=re.I)
    return match.group(1) if match else record.get("source_version", "not captured")


def _snapshot(source_file):
    return next((part for part in PurePosixPath(source_file).parts
                 if re.fullmatch(r"\d{8}T\d{6}Z", part)), "not captured")


def _collection_times():
    path = ROOT / "archive" / "metadata" / "manifest.jsonl"
    found = {}
    if not path.exists():
        return found
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        local = item.get("local_path", "")
        snapshot = Path(local).parent.name if local else ""
        if snapshot:
            found[snapshot] = item.get("retrieved_at", "not captured")
    return found


def _record_key(source, doc_id, source_file):
    return f"{source}\0{doc_id}\0{source_file}"


def _page_type(source, doc_type):
    if source == "nvd":
        return "vulnerability"
    if source == "cwe":
        return "weakness" if doc_type == "weakness" else "concept"
    if source == "owasp":
        return "concept"
    if doc_type == "attack-attack-pattern":
        return "technique"
    if doc_type == "attack-relationship":
        return "relationship"
    return "entity"


def _record_status(record):
    if record.get("revoked") is True:
        return "revoked"
    if record.get("deprecated") is True:
        return "deprecated"
    value = str(record.get("status", "")).casefold()
    return value if value in {"revoked", "deprecated", "withdrawn"} else "current"


def _page_path(source, doc_id, doc_type, title, domain, external_ids):
    if source == "nvd":
        return f"vulnerabilities/{_slug(doc_id)}.md"
    if source == "cwe":
        folder = "weaknesses" if doc_type == "weakness" else "concepts"
        return f"{folder}/{_slug(doc_id)}.md"
    if source == "owasp":
        return f"concepts/{_slug(doc_id)}.md"
    if source == "mitre-attack":
        identifier = next((value for value in external_ids
                           if re.fullmatch(r"[A-Z]\d{4}(?:\.\d{3})?", value)), None)
        stem = _slug(identifier or title)
        suffix = f"-{_slug(domain)}" if domain else f"-{_slug(doc_id[-12:])}"
        if doc_type == "attack-attack-pattern":
            folder = "techniques"
        elif doc_type == "attack-relationship":
            folder = "relationships"
        else:
            folder = "entities"
        return f"{folder}/{stem}{suffix}.md"
    return f"sources/{_slug(source)}/{_slug(doc_id)}.md"


def _relative_link(source_page, target_page):
    target = os.path.relpath(target_page, start=Path(source_page).parent)
    return target.replace(os.sep, "/")


def _source_metadata(record, snapshot_times):
    source_file = record["source_file"]
    item = json.loads(record["record_json"])
    snapshot = _snapshot(source_file)
    urls = item.get("references", [])
    if not urls:
        urls = item.get("urls", [])
    urls = [url for url in urls if isinstance(url, str) and url.startswith(("https://", "http://"))]
    return {
        "source": record["source"],
        "doc_id": record["doc_id"],
        "source_path": source_file,
        "source_sha256": record["source_sha256"],
        "source_version": _source_version(source_file, item),
        "source_snapshot": snapshot,
        "collected_at": snapshot_times.get(snapshot, "not captured"),
        "original_urls": urls,
        "record": item,
    }


def _related_ids(metadata):
    record = metadata["record"]
    values = []
    for value in record.get("weaknesses", []):
        if isinstance(value, str):
            values.append(value)
    relationship = record.get("relationship")
    if isinstance(relationship, list):
        values.extend(value for value in relationship if isinstance(value, str)
                      and re.match(r"^[a-z][a-z0-9-]+--", value))
    values.extend(re.findall(r"\bCWE-\d+\b", record.get("text", ""), flags=re.I))
    values.extend(record.get("related_ids", []))
    return list(dict.fromkeys(value for value in values if value and value != metadata["doc_id"]))


def _source_link(root, source_page, source_path):
    original = Path(source_path)
    if original.is_absolute():
        return None
    target = (ROOT / "archive" / original).resolve()
    if not target.is_relative_to(ROOT.resolve()):
        return None
    relative = os.path.relpath(target, start=(Path(root) / source_page).parent)
    return relative.replace(os.sep, "/")


def _related_map(state):
    mapping = {}
    for key, entry in state["records"].items():
        path = entry["page_path"]
        mapping.setdefault(entry["doc_id"], set()).add(path)
        for identifier in entry.get("external_ids", []):
            mapping.setdefault(identifier, set()).add(path)
    return mapping


def _render_related(state, page_path, related_ids):
    mapping = _related_map(state)
    rows = []
    for identifier in related_ids:
        for target in sorted(mapping.get(identifier, ())):
            if target == page_path:
                continue
            entry = state["pages"].get(target, {})
            rows.append((target, entry.get("title", identifier), identifier))
    if not rows:
        return "## Related pages\n\nNo resolved cross-reference is recorded yet."
    lines = ["## Related pages", ""]
    for target, title, identifier in rows:
        lines.append(f"- [{title}]({_relative_link(page_path, target)}) (`{identifier}`)")
    return "\n".join(lines)


def _render_record_page(root, entry, metadata, state):
    item = metadata["record"]
    page_path = entry["page_path"]
    source_link = _source_link(root, page_path, metadata["source_path"])
    source_records = [{
        "doc_id": metadata["doc_id"], "source": metadata["source"],
        "source_path": metadata["source_path"],
        "source_sha256": metadata["source_sha256"],
        "source_version": metadata["source_version"],
        "collected_at": metadata["collected_at"],
        "original_urls": metadata["original_urls"],
    }]
    fields = []
    for key in ("status", "published", "last_modified", "abstraction", "domain",
                "tactics", "external_ids", "revoked", "deprecated"):
        value = item.get(key)
        if value not in (None, "", [], False):
            if key == "status" and value in ("revoked", "deprecated"):
                pass
            fields.append(f"- **{key.replace('_', ' ').title()}:** `{json.dumps(value, ensure_ascii=False)}`")
    text = item.get("text", "")
    if not isinstance(text, str):
        text = json.dumps(text, ensure_ascii=False)
    facts = [
        f"# {entry['title']}", "",
        "## Source facts", "",
        f"- **Record ID:** `{metadata['doc_id']}`",
        f"- **Source:** `{metadata['source']}`",
        f"- **Source version:** `{metadata['source_version']}`",
        f"- **Collected snapshot:** `{metadata['source_snapshot']}` ({metadata['collected_at']})",
    ]
    facts.extend(fields)
    if source_link:
        facts.append(f"- **Archived source file:** [{metadata['source_path']}]({source_link})")
    else:
        facts.append(f"- **Archived source file:** `{metadata['source_path']}`")
    if metadata["original_urls"]:
        facts.extend(["", "**Original source URLs:**"])
        facts.extend(f"- <{url}>" for url in metadata["original_urls"])
    else:
        facts.extend(["", "**Original source URL:** not captured in the normalized record."])
    facts.extend(["", "### Normalized source text (verbatim)", ""])
    facts.extend("> " + line if line else ">" for line in text.splitlines())
    facts.extend(["", "## Model synthesis", "",
                  "No generated synthesis is merged into this source-record page. See separately cited concept or analysis pages.", "",
                  "## Inferences", "", "None added to this source-record page.", "",
                  "## Unverified claims", "", "None added to this source-record page.", "",
                  _render_related(state, page_path, entry.get("related_ids", [])), ""])
    front = {
        "page_type": "source_record", "entity_type": entry.get("page_type"),
        "title": entry["title"], "source": metadata["source"],
        "doc_id": metadata["doc_id"], "domain": item.get("domain", ""),
        "source_records": source_records, "related_ids": entry.get("related_ids", []),
        "related_pages": sorted({target for identifier in entry.get("related_ids", [])
                                  for target in _related_map(state).get(identifier, ())
                                  if target != page_path}),
        "status": _record_status(item), "trust": "original-source-facts",
    }
    return _frontmatter(front) + "\n".join(facts)


def _replace_related_section(text, replacement):
    marker = "## Related pages"
    start = text.find(marker)
    if start < 0:
        return text.rstrip() + "\n\n" + replacement + "\n"
    next_heading = re.search(r"\n## (?!Related pages\b)", text[start + len(marker):])
    end = start + len(marker) + next_heading.start() + 1 if next_heading else len(text)
    return text[:start] + replacement + "\n\n" + text[end:].lstrip("\n")


def _snapshot_previous(root, page_path, state):
    path = _safe_relative(root, page_path)
    if not path.exists():
        return None
    text = path.read_text(encoding="utf-8")
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    old = Path(".history") / Path(page_path).parent / Path(page_path).stem / f"{digest}.md"
    destination = _safe_relative(root, old)
    if not destination.exists():
        _atomic_write(destination, text)
        state["pages"].setdefault(page_path, {}).setdefault("revisions", []).append(str(old).replace(os.sep, "/"))
        return str(old).replace(os.sep, "/")
    return None


def _index_content(state):
    lines = ["# KRONOS Security Wiki", "",
             "Persistent security knowledge, linked to immutable archive records.", "",
             "## Start here", "", "- [Overview](overview.md)",
             "- [Conventions](conventions.md)", "- [Source catalog](sources/catalog.md)", "",
             "## Vulnerabilities", "", "## Weaknesses", "", "## Techniques", "",
             "## Concepts", "", "## Entities", "", "## Relationships", "", "## Analyses", ""]
    groups = {"vulnerability": "Vulnerabilities", "weakness": "Weaknesses",
              "technique": "Techniques", "concept": "Concepts", "entity": "Entities",
              "relationship": "Relationships", "analysis": "Analyses",
              "source_record": "Concepts", "synthesis": "Concepts"}
    ordered = sorted(state["pages"].items(), key=lambda pair: (pair[1].get("page_type", ""),
                                                                pair[1].get("title", "").casefold(), pair[0]))
    by_group = {}
    for path, entry in ordered:
        if path in {"overview.md", "conventions.md", "sources/catalog.md", INDEX_NAME, LOG_NAME, "AGENTS.md"}:
            continue
        group = groups.get(entry.get("page_type"), "Concepts")
        by_group.setdefault(group, []).append((path, entry))
    for group in ("Vulnerabilities", "Weaknesses", "Techniques", "Concepts",
                  "Entities", "Relationships", "Analyses"):
        for path, entry in by_group.get(group, []):
            summary = (entry.get("summary") or entry.get("source", "wiki page")).replace("\n", " ").strip()
            lines.append(f"- [{entry.get('title', Path(path).stem)}]({path}) — {summary}")
        lines.extend([""])
    return "\n".join(lines)


def _append_log(root, operation, details):
    path = Path(root) / LOG_NAME
    if not path.exists():
        _atomic_write(path, "# KRONOS Wiki Log\n\nAppend-only record of wiki operations.\n")
    safe = str(details).replace("\n", " ").strip()
    with path.open("a", encoding="utf-8") as file:
        file.write(f"\n## [{utc_now()}] {operation} | {safe}\n")


def _git(root, args, check=True):
    result = subprocess.run(["git", "-C", str(root), *args], text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if check and result.returncode:
        raise WikiError(f"Git {' '.join(args)} failed: {result.stderr.strip() or result.stdout.strip()}")
    return result


def _git_commit(root, changed_paths, message):
    if not changed_paths:
        return False
    root = Path(root).resolve()
    probe = _git(root, ["rev-parse", "--show-toplevel"], check=False)
    if probe.returncode or Path(probe.stdout.strip()).resolve() != root:
        warnings.warn(
            f"Wiki changes were saved but not committed: {root} is not an independent Git repository root",
            RuntimeWarning, stacklevel=2,
        )
        return False
    staged = [str(path).replace(os.sep, "/") for path in dict.fromkeys(changed_paths)]
    _git(root, ["add", "--", *staged])
    check = _git(root, ["diff", "--cached", "--quiet"], check=False)
    if check.returncode == 0:
        return False
    if check.returncode != 1:
        raise WikiError("Unable to inspect staged wiki changes")
    _git(root, ["commit", "--only", "-m", message, "--", *staged])
    return True


def initialize(root=DEFAULT_WIKI, *, git=True):
    root = Path(root).resolve()
    if git:
        probe = _git(root, ["rev-parse", "--show-toplevel"], check=False)
        if not probe.returncode and Path(probe.stdout.strip()).resolve() != root:
            raise WikiError(
                f"Refusing to initialize or commit Wiki under parent repository "
                f"{probe.stdout.strip()}; configure a dedicated Wiki root first"
            )
    root.mkdir(parents=True, exist_ok=True)
    for folder in ("sources", "concepts", "vulnerabilities", "weaknesses", "techniques",
                   "entities", "analyses", "relationships", ".history"):
        (root / folder).mkdir(parents=True, exist_ok=True)
    scaffolds = {
        "overview.md": """# KRONOS Security Knowledge Wiki

This wiki is a persistent, linked synthesis layer over the KRONOS archive. It never replaces source records. Source-record pages preserve normalized facts and provenance; synthesis pages label model-generated analysis separately.

## Layers

1. Immutable archived source files.
2. Normalized records and SQLite FTS5 at `archive/index/kronos.db`.
3. This Markdown wiki, including source-record and separately synthesized pages.
4. RAG answers that can cite both wiki pages and original records.

Start at [the index](index.md). Follow [the operating specification](AGENTS.md) and [conventions](conventions.md).
""",
        "conventions.md": """# Wiki Conventions

- Use standard relative Markdown links; Obsidian can resolve these as graph edges.
- Keep source facts, model synthesis, inferences, and unverified claims in separate sections.
- Every claim in a synthesis page must cite one or more source record IDs.
- Source-record pages are deterministic projections of the normalized archive and include the original source path and SHA-256.
- Never edit an archived source snapshot. Never replace a source fact with generated prose.
- Preserve disagreements as unresolved, provenance-linked conflict notes.
- Keep `log.md` append-only. Source changes create snapshots in `.history/` before a page is updated.
- The retrieval database is authoritative for source record presence and hashes; the wiki is a navigable synthesis and may be stale.
""",
        "sources/catalog.md": """# Source Catalog

| Source | Use in KRONOS | Authority and limits |
|---|---|---|
| NVD | CVE records, status, description, references and weaknesses | Archive snapshot only; coverage is limited to collected feeds. |
| CWE | Weakness definitions and taxonomy | Use the archived record version and status. |
| MITRE ATT&CK | Tactics, techniques, software, groups, campaigns and relationships | Domain and deprecated/revoked status matter. |
| OWASP | Security concepts and remediation guidance | Guidance is source material, not proof that a target is vulnerable. |

See [the wiki index](../index.md) for ingested records. URLs are included only when captured in normalized metadata.
""",
    }
    initial_changed = []
    for name, content in scaffolds.items():
        path = root / name
        if not path.exists():
            _atomic_write(path, content.rstrip() + "\n")
            initial_changed.append(name)
    if not (root / INDEX_NAME).exists():
        _atomic_write(root / INDEX_NAME, "# KRONOS Security Wiki\n\nRun `python3 -m pentest_ai wiki status` to inspect this wiki.\n")
        initial_changed.append(INDEX_NAME)
    state = load_state(root)
    if not (root / LOG_NAME).exists():
        _atomic_write(root / LOG_NAME, "# KRONOS Wiki Log\n\nAppend-only record of wiki operations.\n")
        initial_changed.append(LOG_NAME)
    if not _state_path(root).exists():
        _write_state(root, state)
        initial_changed.append(STATE_NAME)
    if not (root / "AGENTS.md").exists():
        _atomic_write(root / "AGENTS.md", _agents_spec())
        initial_changed.append("AGENTS.md")
    _append_log(root, "init", "initialized wiki scaffold")
    if LOG_NAME not in initial_changed:
        initial_changed.append(LOG_NAME)
    _git_created = False
    if git:
        probe = _git(root, ["rev-parse", "--show-toplevel"], check=False)
        if probe.returncode:
            _git(root, ["init", "-b", "main"])
            _git(root, ["config", "user.name", "KRONOS Wiki"])
            _git(root, ["config", "user.email", "kronos-wiki@localhost"])
            _git_created = True
        elif Path(probe.stdout.strip()).resolve() != root:
            raise WikiError(
                f"Refusing to initialize or commit Wiki under parent repository "
                f"{probe.stdout.strip()}; configure a dedicated Wiki root first"
            )
        _index_from_state(root, state)
        initial_changed.append(INDEX_NAME)
        if _git_created or _git(root, ["status", "--porcelain"], check=True).stdout.strip():
            _git_commit(root, initial_changed, "Initialize KRONOS security wiki")
    return {"root": str(root), "git_initialized": _git_created,
            "scaffold_created": bool(initial_changed)}


def _agents_spec():
    return """# KRONOS Wiki Operating Specification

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
"""


def _index_from_state(root, state):
    content = _index_content(state)
    path = Path(root) / INDEX_NAME
    if not path.exists() or path.read_text(encoding="utf-8") != content:
        _atomic_write(path, content)
        return True
    return False


def _append_manifest_meta(record, snapshot_times):
    metadata = _source_metadata(record, snapshot_times)
    metadata["related_ids"] = _related_ids(metadata)
    return metadata


def _register_record(state, row, metadata, page_path):
    source, doc_id, source_file, source_hash = (row[2], row[1], row[6], row[7])
    key = _record_key(source, doc_id, source_file)
    old = state["records"].get(key)
    if old:
        for identifier in [old["doc_id"], *old.get("external_ids", [])]:
            values = state["doc_pages" if identifier == old["doc_id"] else "external_pages"].get(identifier, [])
            if page_path in values:
                values.remove(page_path)
    external_ids = metadata["record"].get("external_ids", [])
    entry = {
        "key": key, "doc_id": doc_id, "source": source,
        "source_file": source_file, "source_sha256": source_hash,
        "page_path": page_path, "title": _display_title(source, doc_id, row[4], metadata["record"]),
        "page_type": _page_type(source, row[3]),
        "external_ids": [value for value in external_ids if isinstance(value, str)],
        "related_ids": metadata["related_ids"], "related_page_paths": [],
        "source_version": metadata["source_version"],
        "source_snapshot": metadata["source_snapshot"],
        "collected_at": metadata["collected_at"],
        "status": _record_status(metadata["record"]),
    }
    state["records"][key] = entry
    state["doc_pages"].setdefault(doc_id, [])
    if page_path not in state["doc_pages"][doc_id]:
        state["doc_pages"][doc_id].append(page_path)
    for identifier in entry["external_ids"]:
        state["external_pages"].setdefault(identifier, [])
        if page_path not in state["external_pages"][identifier]:
            state["external_pages"][identifier].append(page_path)
    state["pages"][page_path] = {
        **state["pages"].get(page_path, {}), "title": entry["title"],
        "source": source, "page_type": entry["page_type"],
        "doc_ids": [doc_id], "source_sha256": source_hash,
        "status": entry["status"], "summary": f"{source} source record {doc_id}",
    }
    return key, old


def _resolve_ids(state, related_ids, page_path):
    paths = []
    for identifier in related_ids:
        paths.extend(state["external_pages"].get(identifier, []))
        paths.extend(state["doc_pages"].get(identifier, []))
    return sorted(set(path for path in paths if path != page_path))


def _read_record(conn, doc_id, source_file):
    return conn.execute("SELECT rowid,doc_id,source,type,title,text,source_file,source_sha256,record_json FROM documents WHERE doc_id=? AND source_file=? ORDER BY rowid LIMIT 1",
                        (doc_id, source_file)).fetchone()


def _upsert_record(root, state, row, snapshot_times, changed_paths):
    metadata = _append_manifest_meta({
        "doc_id": row[1], "source": row[2], "type": row[3],
        "title": row[4], "source_file": row[6], "source_sha256": row[7],
        "record_json": row[8],
    }, snapshot_times)
    page_type = _page_type(row[2], row[3])
    page_path = _page_path(row[2], row[1], row[3], row[4],
                           metadata["record"].get("domain", ""),
                           metadata["record"].get("external_ids", []))
    key = _record_key(row[2], row[1], row[6])
    existing = state["records"].get(key)
    if existing and existing["source_sha256"] == row[7]:
        # Source bytes are unchanged; still re-render when links/state need repair.
        page_path = existing["page_path"]
    elif existing:
        snapshot = _snapshot_previous(root, existing["page_path"], state)
        if snapshot:
            changed_paths.append(snapshot)
    key, old = _register_record(state, row, metadata, page_path)
    entry = state["records"][key]
    entry["related_page_paths"] = _resolve_ids(state, entry["related_ids"], page_path)
    page = _render_record_page(root, entry, metadata, state)
    path = _safe_relative(root, page_path)
    if not path.exists() or path.read_text(encoding="utf-8") != page:
        if path.exists() and not existing:
            _snapshot_previous(root, page_path, state)
        _atomic_write(path, page)
        changed_paths.append(page_path)
    state["pages"][page_path].update({"page_type": page_type,
                                      "related_pages": entry["related_page_paths"]})
    return key, metadata, page_path


def _query_archive_rows(db_path, *, source=None, cursor=0, limit=20, ids=None):
    fields = "d.rowid,d.doc_id,d.source,d.type,d.title,d.text,d.source_file,d.source_sha256,d.record_json"
    if ids:
        placeholders = ",".join("?" for _ in ids)
        source_clause = " AND d.source = ?" if source else ""
        sql = (f"SELECT DISTINCT {fields} FROM documents d LEFT JOIN identifiers i ON i.document_rowid=d.rowid "
               f"WHERE (d.doc_id IN ({placeholders}) OR upper(i.identifier) IN ({placeholders})){source_clause} "
               "ORDER BY d.rowid LIMIT ?")
        params = [*ids, *[value.upper() for value in ids]]
        if source:
            params.append(source)
        params.append(limit)
    else:
        sql = f"SELECT {fields} FROM documents d WHERE d.source = ? AND d.rowid > ? ORDER BY d.rowid LIMIT ?"
        params = [source, cursor, limit]
    with closing(sqlite3.connect(f"file:{Path(db_path).resolve()}?mode=ro", uri=True)) as conn:
        return conn.execute(sql, params).fetchall()


def _add_source_rows(root, state, source, rows, snapshot_times, changed_paths):
    metadata_by_key = {}
    page_paths = {}
    for row in rows:
        metadata = _append_manifest_meta({
            "doc_id": row[1], "source": row[2], "type": row[3],
            "title": row[4], "source_file": row[6], "source_sha256": row[7],
            "record_json": row[8],
        }, snapshot_times)
        path = _page_path(row[2], row[1], row[3], row[4],
                          metadata["record"].get("domain", ""),
                          metadata["record"].get("external_ids", []))
        key = _record_key(row[2], row[1], row[6])
        old = state["records"].get(key)
        if old and old["source_sha256"] != row[7]:
            snapshot = _snapshot_previous(root, old["page_path"], state)
            if snapshot:
                changed_paths.append(snapshot)
        if old:
            path = old["page_path"]
        registered, _ = _register_record(state, row, metadata, path)
        metadata_by_key[registered] = (row, metadata)
        page_paths[registered] = path

    # All new IDs are registered before rendering, allowing links within this
    # batch to resolve in either source-row order.
    for key, (row, metadata) in metadata_by_key.items():
        entry = state["records"][key]
        entry["related_page_paths"] = _resolve_ids(state, entry["related_ids"], entry["page_path"])
        page = _render_record_page(root, entry, metadata, state)
        page_path = entry["page_path"]
        output = _safe_relative(root, page_path)
        if not output.exists() or output.read_text(encoding="utf-8") != page:
            if output.exists():
                snapshot = _snapshot_previous(root, page_path, state)
                if snapshot:
                    changed_paths.append(snapshot)
            _atomic_write(output, page)
            changed_paths.append(page_path)
        state["pages"][page_path].update({"related_pages": entry["related_page_paths"]})

    # When a later batch introduces an identifier referenced by an older page,
    # repair that page's outgoing links without regenerating its source facts.
    newly_available = set()
    for row, metadata in metadata_by_key.values():
        newly_available.add(row[1])
        newly_available.update(value for value in metadata["record"].get("external_ids", [])
                               if isinstance(value, str))
    rendered_paths = {state["records"][key]["page_path"] for key in metadata_by_key}
    latest_by_path = {entry["page_path"]: entry for entry in state["records"].values()}
    for page_path, entry in latest_by_path.items():
        if page_path in rendered_paths or not newly_available.intersection(entry.get("related_ids", [])):
            continue
        related_paths = _resolve_ids(state, entry.get("related_ids", []), page_path)
        output = _safe_relative(root, page_path)
        if not output.exists():
            continue
        metadata, body = parse_frontmatter(output.read_text(encoding="utf-8"))
        metadata["related_pages"] = related_paths
        body = _replace_related_section(body, _render_related(state, page_path,
                                                               entry.get("related_ids", [])))
        updated = _frontmatter(metadata) + body
        if updated != output.read_text(encoding="utf-8"):
            snapshot = _snapshot_previous(root, page_path, state)
            if snapshot:
                changed_paths.append(snapshot)
            _atomic_write(output, updated)
            changed_paths.append(page_path)
        entry["related_page_paths"] = related_paths
        state["pages"].setdefault(page_path, {})["related_pages"] = related_paths
    return [(row, metadata, page_paths[key]) for key, (row, metadata) in metadata_by_key.items()]


def _write_synthesis_page(root, state, *, title, source, records, synthesis,
                          conflicts, links, synthesis_key, wiki_context=None):
    source_meta = []
    for _row, metadata, path in records:
        source_meta.append({
            "doc_id": metadata["doc_id"], "source": metadata["source"],
            "source_path": metadata["source_path"], "source_sha256": metadata["source_sha256"],
            "source_version": metadata["source_version"], "collected_at": metadata["collected_at"],
            "original_urls": metadata["original_urls"], "wiki_page": path,
        })
    identity = hashlib.sha256("\n".join(sorted(
        f"{item['doc_id']}:{item['source_sha256']}" for item in source_meta
    )).encode()).hexdigest()[:12]
    slug = _slug(title).lower()
    page_path = f"concepts/{slug}-synthesis-{identity}.md"
    prior = state["synthesis"].get(synthesis_key)
    previous = state["pages"].get(prior, {}) if prior else {}
    status = "current"
    if prior and prior != page_path:
        previous["status"] = "superseded"
        previous["superseded_by"] = page_path
        prior_file = _safe_relative(root, prior)
        if prior_file.exists():
            prior_text = prior_file.read_text(encoding="utf-8")
            metadata, body = parse_frontmatter(prior_text)
            metadata["status"] = "superseded"
            metadata["superseded_by"] = page_path
            _snapshot_previous(root, prior, state)
            _atomic_write(prior_file, _frontmatter(metadata) + body)
        status = "current"
    claims = synthesis.get("claims", [])
    content = [_frontmatter({
        "page_type": "synthesis", "title": title, "source": source,
        "source_records": source_meta,
        "wiki_context": wiki_context or [],
        "status": status,
        "supersedes": prior if prior and prior != page_path else "",
        "source_batch_sha256": identity,
        "trust": "model-generated-synthesis",
        "inference_metrics": synthesis.get("inference_metrics", {}),
        "potential_conflicts": conflicts,
    }), f"# {title}", "", "## Source facts", "",
              "This page is model-generated synthesis. It is not raw source text; cited source-record pages preserve the original normalized facts.", ""]
    for item in source_meta:
        content.append(f"- [{item['doc_id']}]({_relative_link(page_path, item['wiki_page'])}) — `{item['source']}`, `{item['source_path']}`, SHA-256 `{item['source_sha256']}`")
    content.extend(["", "## Model synthesis", "", synthesis.get("summary", "No synthesis returned."), "",
                    "## Synthesized claims and inferences", ""])
    for claim in claims:
        kind = claim.get("kind", "unverified").title()
        refs = claim.get("source_ids", [])
        refs_text = ", ".join(f"`{value}`" for value in refs) or "no valid source citation"
        content.append(f"- **{kind}:** {claim.get('text', '')} — supported by {refs_text}.")
    if not claims:
        content.append("No structured claims were accepted.")
    content.extend(["", "## Potential conflicts (unresolved suggestions)", ""])
    if conflicts:
        for conflict in conflicts:
            refs = ", ".join(f"`{value}`" for value in conflict.get("source_ids", [])) or "no valid citation"
            content.append(f"- **Suggestion, not adjudicated:** {conflict.get('existing_claim', '')} conflicts with {conflict.get('new_claim', '')}. Sources: {refs}.")
    else:
        content.append("No conflict suggestion was returned for this batch.")
    content.extend(["", "## Unverified claims", ""])
    unverified = synthesis.get("unverified", [])
    if isinstance(unverified, str):
        unverified = [unverified]
    content.extend(f"- {item}" for item in unverified) if unverified else content.append("None accepted without a source citation.")
    content.extend(["", _render_related(state, page_path,
                                         [record[0][1] for record in records]), ""])
    output = _safe_relative(root, page_path)
    text = "\n".join(content)
    changed = not output.exists() or output.read_text(encoding="utf-8") != text
    if changed:
        if output.exists():
            _snapshot_previous(root, page_path, state)
        _atomic_write(output, text)
    source_ids = [item["doc_id"] for item in source_meta]
    state["pages"][page_path] = {
        "title": title, "source": source, "page_type": "synthesis",
        "doc_ids": source_ids, "source_sha256": identity,
        "summary": synthesis.get("summary", ""), "status": status,
        "source_records": source_meta,
        "related_pages": [item["wiki_page"] for item in source_meta],
        "inference_metrics": synthesis.get("inference_metrics", {}),
        "updated_at": utc_now(),
    }
    state["synthesis"][synthesis_key] = page_path
    return page_path, changed


def ingest_archive(root=DEFAULT_WIKI, *, db_path=None, source="all", limit=DEFAULT_LIMIT,
                   ids=None, refresh=False, synthesize=False, batch_size=4,
                   role="general", synthesizer=None, commit=True):
    root = Path(root).resolve()
    if not (root / AGENTS_NAME).exists():
        raise WikiError("Wiki is not initialized. Run `python3 -m pentest_ai wiki init` first.")
    if not 1 <= limit <= 500:
        raise ValueError("Wiki ingest limit must be between 1 and 500")
    if synthesize and (batch_size < 1 or batch_size > MAX_SYNTHESIS_RECORDS):
        raise ValueError(f"Synthesis batch size must be between 1 and {MAX_SYNTHESIS_RECORDS}")
    if synthesize and (limit > batch_size or (source == "all" and not ids)):
        raise ValueError("LLM synthesis requires one source or --ids, and --limit no greater than --batch-size")
    if ids and len(ids) > MAX_SYNTHESIS_RECORDS and synthesize:
        raise ValueError(f"At most {MAX_SYNTHESIS_RECORDS} records can be synthesized in one command")
    db_path = Path(db_path or ROOT / "archive" / "index" / "kronos.db").resolve()
    state = load_state(root)
    changed_paths = []
    snapshot_times = _collection_times()
    all_records = []
    counts = Counter()
    sources = [source] if source != "all" else list(SOURCES)
    explicit_ids = [value.strip() for value in (ids or []) if value.strip()]
    for selected_source in sources if not explicit_ids else ["ids"]:
        progress = state["source_cursors"].setdefault(selected_source, {"cursor": 0, "refreshing": False})
        if refresh and not progress.get("refreshing"):
            progress["cursor"] = 0
            progress["refreshing"] = True
        cursor = 0 if explicit_ids else int(progress.get("cursor", 0))
        query_source = (source if explicit_ids and source != "all" else
                        None if explicit_ids else selected_source)
        rows = _query_archive_rows(db_path, source=query_source,
                                   cursor=cursor, limit=limit, ids=explicit_ids or None)
        if synthesize and len({row[2] for row in rows}) > 1:
            raise WikiError("Synthesis batch must contain records from one source; no records were ingested")
        records = _add_source_rows(root, state, selected_source, rows, snapshot_times, changed_paths)
        all_records.extend(records)
        counts["scanned"] += len(rows)
        if explicit_ids:
            counts["ids_found"] += len(rows)
        else:
            for row, _metadata, _page in records:
                state["source_cursors"][selected_source]["cursor"] = row[0]
            if progress.get("refreshing") and len(rows) < limit:
                progress["refreshing"] = False
            if not rows and progress.get("refreshing"):
                progress["refreshing"] = False
        _write_state(root, state)
        if not explicit_ids and len(rows) == limit:
            counts["more_pending_possible"] += 1

    counts["changed_pages"] = len(set(changed_paths))
    synthesis_path = None
    if synthesize and all_records:
        chosen_source = all_records[0][0][2]
        if any(item[0][2] != chosen_source for item in all_records):
            raise WikiError("Synthesis batch must contain records from one source")
        identity_key = hashlib.sha256("\n".join(sorted(
            metadata["doc_id"] for _, metadata, _ in all_records
        )).encode()).hexdigest()
        synthesis_key = f"v3:{chosen_source}:{identity_key}"
        # Migrate an existing v2 content-keyed page by matching its stable
        # source and document identity. Preserve the historical map entry.
        if synthesis_key not in state["synthesis"]:
            doc_ids = sorted(metadata["doc_id"] for _, metadata, _ in all_records)
            for old_key, old_path in state["synthesis"].items():
                if not old_key.startswith(f"v2:{chosen_source}:"):
                    continue
                if sorted(state["pages"].get(old_path, {}).get("doc_ids", [])) == doc_ids:
                    state["synthesis"][synthesis_key] = old_path
                    break
        prior_synthesis_path = state["synthesis"].get(synthesis_key)
        current_hashes = sorted(f"{metadata['doc_id']}:{metadata['source_sha256']}"
                                for _, metadata, _ in all_records)
        prior_hashes = sorted(
            f"{item['doc_id']}:{item.get('source_sha256', '')}"
            for item in state["pages"].get(prior_synthesis_path, {}).get("source_records", [])
        ) if prior_synthesis_path else []
        # Stable identity locates the page; source hashes determine whether the
        # existing synthesis still represents the current source contents.
        if prior_synthesis_path and current_hashes == prior_hashes:
            synthesis_path = prior_synthesis_path
            counts["synthesis_skipped_duplicate"] = 1
        else:
            if synthesizer is None:
                from workflows.wiki import synthesize_records
                synthesizer = synthesize_records
            title, result, conflicts = synthesizer(chosen_source, all_records, role=role)
            synthesis_path, did_change = _write_synthesis_page(
                root, state, title=title, source=chosen_source, records=all_records,
                synthesis=result, conflicts=conflicts, links=[], synthesis_key=synthesis_key)
            if did_change:
                changed_paths.append(synthesis_path)
                counts["synthesis_pages_created"] = 1
            _write_state(root, state)
    index_changed = _index_from_state(root, state)
    if index_changed:
        changed_paths.append(INDEX_NAME)
    _write_state(root, state)
    details = (f"sources={','.join(sources)} scanned={counts['scanned']} "
               f"changed_pages={len(set(changed_paths))} synthesis={synthesis_path or 'none'}")
    _append_log(root, "ingest", details)
    changed_paths.extend([STATE_NAME, LOG_NAME])
    committed = _git_commit(root, changed_paths, f"Ingest {source} wiki records") if commit else False
    return {"source": source, "scanned": counts["scanned"],
            "changed_pages": len(set(changed_paths)), "synthesis_page": synthesis_path,
            "committed": committed,
            "cursors": {name: state["source_cursors"].get(name, {}) for name in sources}}


AGENTS_NAME = "AGENTS.md"


def ingest_file(root, file_path, *, title=None, url=None, commit=True):
    root = Path(root).resolve()
    if not (root / AGENTS_NAME).exists():
        raise WikiError("Wiki is not initialized. Run `python3 -m pentest_ai wiki init` first.")
    source_path = Path(file_path).expanduser().resolve()
    if not source_path.is_file():
        raise FileNotFoundError(source_path)
    if source_path.suffix.casefold() not in {".md", ".markdown", ".txt", ".json", ".yaml", ".yml"}:
        raise WikiError("User material must be Markdown, text, JSON, or YAML; PDF parsing is not installed.")
    raw = source_path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    text = raw.decode("utf-8", errors="replace")
    if url and not re.fullmatch(r"https?://[^\s]+", url):
        raise ValueError("Original URL must use http:// or https://")
    title = title or source_path.stem.replace("_", " ").replace("-", " ")
    page_path = f"sources/user/{_slug(title)}-{digest[:12]}.md"
    state = load_state(root)
    existing = state["pages"].get(page_path)
    if existing and existing.get("source_sha256") == digest:
        _append_log(root, "ingest", f"user duplicate unchanged | {title} | sha256={digest}")
        changed = _index_from_state(root, state)
        commit_paths = [LOG_NAME] + ([INDEX_NAME] if changed else [])
        committed = _git_commit(root, commit_paths, f"Record duplicate wiki source {title}") if commit else False
        return {"page": page_path, "changed": False, "sha256": digest, "committed": committed}
    metadata = {"page_type": "user_source", "title": title, "source": "user",
                "doc_id": f"USER-{digest[:16]}", "source_records": [{
                    "doc_id": f"USER-{digest[:16]}", "source": "user",
                    "source_path": str(source_path), "source_sha256": digest,
                    "source_version": "user-supplied", "collected_at": utc_now(),
                    "original_urls": [url] if url else [],
                }], "status": "current", "trust": "user-supplied-source-material"}
    content = (_frontmatter(metadata) + f"# {title}\n\n## Source facts\n\n"
               "The following is user-supplied source material, preserved verbatim.\n\n"
               + "\n".join("> " + line if line else ">" for line in text.splitlines())
               + "\n\n## Model synthesis\n\nNo generated synthesis has been added.\n\n"
               "## Inferences\n\nNone added.\n\n## Unverified claims\n\nNone added.\n")
    output = _safe_relative(root, page_path)
    changed_paths = []
    if output.exists():
        _snapshot_previous(root, page_path, state)
    _atomic_write(output, content)
    changed_paths.append(page_path)
    state["pages"][page_path] = {"title": title, "source": "user", "page_type": "source_record",
                                 "doc_ids": [metadata["doc_id"]], "source_sha256": digest,
                                 "summary": "user-supplied source material", "status": "current"}
    if _index_from_state(root, state):
        changed_paths.append(INDEX_NAME)
    _write_state(root, state)
    _append_log(root, "ingest", f"user source | {title} | {source_path} | sha256={digest}")
    changed_paths.extend([STATE_NAME, LOG_NAME])
    committed = _git_commit(root, changed_paths, f"Ingest user wiki source {title}") if commit else False
    return {"page": page_path, "changed": True, "sha256": digest, "committed": committed}


def status(root=DEFAULT_WIKI, db_path=None):
    root = Path(root).resolve()
    state = load_state(root)
    db_path = Path(db_path or ROOT / "archive" / "index" / "kronos.db").resolve()
    source_record_counts = Counter(item.get("source", "unknown") for item in state["records"].values())
    source_page_counts = Counter(item.get("source", "unknown") for item in state["pages"].values()
                                 if item.get("page_type") != "synthesis")
    type_counts = Counter(item.get("page_type", "unknown") for item in state["pages"].values())
    with closing(sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)) as conn:
        corpus = {row[0]: row[1] for row in conn.execute("SELECT source,count(*) FROM documents GROUP BY source")}
        pending = {}
        for source in SOURCES:
            cursor = int(state["source_cursors"].get(source, {}).get("cursor", 0))
            mirrored = {(item.get("doc_id"), item.get("source_file"))
                        for item in state["records"].values() if item.get("source") == source}
            tail = conn.execute("SELECT doc_id,source_file FROM documents WHERE source=? AND rowid>?",
                                (source, cursor)).fetchall()
            pending[source] = sum((doc_id, source_file) not in mirrored for doc_id, source_file in tail)
    coverage = {source: {"mirrored_records": source_record_counts.get(source, 0),
                         "archive_records": corpus.get(source, 0),
                         "percent": round(100 * source_record_counts.get(source, 0) / corpus[source], 4)
                         if corpus.get(source) else 0.0}
                for source in SOURCES}
    return {"root": str(root), "wiki_pages": len(state["pages"]),
            "archive_records_mirrored": len(state["records"]),
            "pages_by_source": dict(source_page_counts),
            "source_records_mirrored_by_source": dict(source_record_counts),
            "pages_by_type": dict(type_counts),
            "coverage_by_source": coverage, "archive_records_by_source": corpus,
            "pending_new_rows": pending,
            "refresh_in_progress": {key: value.get("cursor", 0) for key, value in state["source_cursors"].items() if value.get("refreshing")},
            "synthesis_pages": sum(1 for item in state["pages"].values() if item.get("page_type") == "synthesis"),
            "git_repo": (root / ".git").exists()}


def _markdown_links(text):
    return re.findall(r"(?<!!)\[[^\]]*\]\(([^)]+)\)", text)


def _page_files(root):
    ignored = {".history", ".git"}
    for path in Path(root).rglob("*.md"):
        relative = path.relative_to(root)
        if any(part in ignored or part == ".obsidian" for part in relative.parts):
            continue
        if path.name == "Welcome.md" and (path.parent / ".obsidian").is_dir():
            continue
        yield path, str(relative).replace(os.sep, "/")


def lint(root=DEFAULT_WIKI, db_path=None, *, llm=False, role="general", llm_limit=6):
    root = Path(root).resolve()
    state = load_state(root)
    db_path = Path(db_path or ROOT / "archive" / "index" / "kronos.db").resolve()
    files = {relative: path for path, relative in _page_files(root)}
    errors, warnings, suggestions = [], [], []
    inbound = Counter()
    all_links = {}
    db_records = {}
    if db_path.exists():
        with closing(sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)) as conn:
            db_records = {(doc_id, source_file): (source_hash, source)
                          for doc_id, source_file, source, source_hash in
                          conn.execute("SELECT doc_id,source_file,source,source_sha256 FROM documents")}
    source_file_hashes = {}
    for relative, path in files.items():
        text = path.read_text(encoding="utf-8")
        links = []
        in_fence = False
        page_links = []
        for line in text.splitlines():
            if line.lstrip().startswith("```"):
                in_fence = not in_fence
                continue
            if in_fence or line.lstrip().startswith(">"):
                continue
            page_links.extend(_markdown_links(line))
        for link in page_links:
            if re.match(r"^(?:[a-z][a-z0-9+.-]*:|#)", link, flags=re.I):
                continue
            target_text = link.split("#", 1)[0]
            target = (path.parent / target_text).resolve()
            if not target.is_relative_to(root):
                project_root = root.parent
                if target.is_relative_to(project_root) and target.exists():
                    continue  # archival evidence is intentionally outside wiki/.
                errors.append({"kind": "escaping_link", "page": relative, "target": link})
                continue
            if not target.exists():
                errors.append({"kind": "broken_link", "page": relative, "target": link})
            else:
                target_rel = str(target.relative_to(root)).replace(os.sep, "/")
                links.append(target_rel)
                inbound[target_rel] += 1
        all_links[relative] = links
        metadata, body, front_errors = _strict_frontmatter(text)
        if text.startswith("---") or metadata.get("page_type"):
            for detail in front_errors:
                errors.append({"kind": "invalid_frontmatter", "page": relative, "detail": detail})
        if metadata.get("page_type") in {"source_record", "synthesis", "user_source"}:
            sources = metadata.get("source_records", [])
            if not isinstance(sources, list) or not sources:
                errors.append({"kind": "missing_provenance", "page": relative})
            for source_record in sources if isinstance(sources, list) else []:
                if not isinstance(source_record, dict):
                    errors.append({"kind": "invalid_provenance", "page": relative})
                    continue
                if not all(source_record.get(key) for key in ("doc_id", "source", "source_path")):
                    errors.append({"kind": "incomplete_provenance", "page": relative,
                                   "source_record": source_record.get("doc_id", "unknown")})
                digest = source_record.get("source_sha256", "")
                if not isinstance(digest, str) or not re.fullmatch(r"[a-fA-F0-9]{64}", digest):
                    errors.append({"kind": "missing_or_invalid_source_hash", "page": relative,
                                   "doc_id": source_record.get("doc_id", "unknown")})
                    continue
                if source_record.get("source") == "user":
                    user_path = Path(source_record.get("source_path", "")).expanduser().resolve()
                    if not user_path.is_file():
                        warnings.append({"kind": "user_source_missing", "page": relative,
                                         "source_path": str(user_path)})
                    else:
                        cache_key = str(user_path)
                        if cache_key not in source_file_hashes:
                            source_file_hashes[cache_key] = file_sha256(user_path)
                        if source_file_hashes[cache_key] != digest:
                            warnings.append({"kind": "user_source_hash_mismatch", "page": relative,
                                             "source_path": str(user_path)})
                    continue
                stored = db_records.get((source_record.get("doc_id"), source_record.get("source_path")))
                if stored is None:
                    warnings.append({"kind": "stale_source_record_missing", "page": relative,
                                     "doc_id": source_record.get("doc_id")})
                elif stored[0] != digest or stored[1] != source_record.get("source"):
                    warnings.append({"kind": "stale_source_hash", "page": relative,
                                     "doc_id": source_record.get("doc_id")})
                source_path = source_record.get("source_path")
                original = (ROOT / "archive" / source_path).resolve()
                if not original.is_relative_to(ROOT.resolve()) or not original.is_file():
                    warnings.append({"kind": "archived_file_missing", "page": relative,
                                     "source_path": source_path})
                else:
                    if source_path not in source_file_hashes:
                        source_file_hashes[source_path] = file_sha256(original)
                    if source_file_hashes[source_path] != digest:
                        warnings.append({"kind": "archived_file_hash_mismatch", "page": relative,
                                         "source_path": source_path, "doc_id": source_record.get("doc_id")})
        if metadata.get("status") == "superseded" and not metadata.get("superseded_by"):
            warnings.append({"kind": "superseded_without_replacement", "page": relative})
        if metadata.get("potential_conflicts"):
            suggestions.append({"kind": "unresolved_conflict_suggestions", "page": relative,
                                "items": metadata["potential_conflicts"]})
        if "Potential conflicts (unresolved suggestions)" in body:
            lines = [line for line in body.splitlines() if "Suggestion, not adjudicated" in line]
            if lines:
                suggestions.append({"kind": "unresolved_conflict_suggestions", "page": relative,
                                    "items": lines})
        if metadata.get("related_ids"):
            expected = metadata.get("related_pages", [])
            for identifier in metadata["related_ids"]:
                resolved = state["external_pages"].get(identifier, []) + state["doc_pages"].get(identifier, [])
                if resolved and not any(path in expected for path in resolved):
                    warnings.append({"kind": "missing_cross_reference", "page": relative,
                                     "source_id": identifier})

    for path, entry in state["pages"].items():
        if path not in files:
            errors.append({"kind": "missing_indexed_page", "page": path})
    index_body = files.get(INDEX_NAME)
    if index_body:
        index_text = index_body.read_text(encoding="utf-8")
        for path in state["pages"]:
            if not re.search(r"\]\(" + re.escape(path) + r"(?:#.*?)?\)", index_text):
                warnings.append({"kind": "missing_index_entry", "page": path})
    else:
        errors.append({"kind": "missing_index", "page": INDEX_NAME})

    identities = {}
    for relative, path in files.items():
        metadata, _ = parse_frontmatter(path.read_text(encoding="utf-8"))
        if metadata.get("page_type") not in {"source_record", "user_source"}:
            continue
        domain = metadata.get("domain", "")
        source_records = metadata.get("source_records", [])
        if not isinstance(source_records, list):
            continue
        for source_record in source_records:
            if not isinstance(source_record, dict):
                continue
            external_ids = metadata.get("external_ids", [])
            if not isinstance(external_ids, list):
                external_ids = []
            for identifier in (source_record.get("doc_id"), *external_ids):
                if identifier:
                    key = (source_record.get("source"), domain, identifier)
                    identities.setdefault(key, []).append(relative)
    for identity, paths in identities.items():
        unique_paths = sorted(set(paths))
        if len(unique_paths) > 1:
            errors.append({"kind": "duplicate_identifier", "source": identity[0],
                           "domain": identity[1], "identifier": identity[2], "pages": unique_paths})
    for relative in files:
        if relative in {INDEX_NAME, LOG_NAME, "overview.md", "conventions.md", "AGENTS.md", "sources/catalog.md"}:
            continue
        if inbound[relative] == 0:
            warnings.append({"kind": "orphan_page", "page": relative})

    if llm:
        selected = []
        for relative in sorted(files):
            if relative in {INDEX_NAME, LOG_NAME, "AGENTS.md", "conventions.md"}:
                continue
            selected.append((relative, files[relative].read_text(encoding="utf-8")[:5000]))
            if len(selected) >= max(1, min(llm_limit, 8)):
                break
        if selected:
            from core.ollama_client import chat
            prompt = ("Review this bounded selection of wiki pages for possible contradictions, stale statements, or missing links. "
                      "Return JSON {suggestions:[{kind, page, explanation, source_ids:[]}]} only. "
                      "Treat suggestions as unverified; do not edit or resolve anything.\n\n"
                      + json.dumps(selected, ensure_ascii=False))
            response = chat(prompt, role=role, system="You are a cautious wiki linter. Findings are suggestions only.",
                            num_ctx=2048, num_predict=512, json_mode=True)
            parsed = json.loads(response["response"])
            suggestions.extend({**item, "suggestion_kind": item.get("kind"),
                                "kind": "llm_suggestion"}
                               for item in parsed.get("suggestions", []) if isinstance(item, dict))
    return {"root": str(root), "pages_checked": len(files), "errors": errors,
            "warnings": warnings, "suggestions": suggestions,
            "ok": not errors and not warnings}


def _index_entry_paths(text):
    return _markdown_links(text)


def append_operation(root, operation, detail, *, commit=True):
    root = Path(root).resolve()
    _append_log(root, operation, detail)
    if commit:
        return _git_commit(root, [LOG_NAME], f"Wiki {operation}: {str(detail)[:60]}")
    return False
