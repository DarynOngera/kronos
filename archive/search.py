"""Search the local KRONOS SQLite archive."""

import argparse
from contextlib import closing
import json
import re
import sqlite3
from pathlib import Path

DB = Path(__file__).resolve().parent / "index" / "kronos.db"
IDENTIFIER_PATTERN = re.compile(
    r"^(?:CVE-\d{4}-\d+|CWE-\d+|T\d{4}(?:\.\d{3})?|"
    r"C\d{4}|G\d{4}|S\d{4}|M\d{4}|E\d{4})$",
    re.IGNORECASE,
)


def fts_query(query, phrase=False):
    """Build safe FTS5 syntax from user text; never accept raw operators."""
    value = query.strip()
    if not value:
        return None
    if phrase:
        return '"' + value.replace('"', '""') + '"'
    # Quote each lexical term, then require all terms. This also makes words
    # such as OR and punctuation harmless FTS input rather than operators.
    tokens = re.findall(r"[\w]+(?:[-'][\w]+)*", value, flags=re.UNICODE)
    if not tokens:
        return None
    return " AND ".join('"' + token.replace('"', '""') + '"' for token in tokens)


def search(query, source=None, limit=10, phrase=False, include_historical=False,
           db_path=DB, domain=None):
    """Return matching rows with source paths and hashes preserved."""
    if not 1 <= limit <= 100:
        raise ValueError("Limit must be between 1 and 100")
    query = query.strip()
    if not query:
        return "Empty query", []

    select = """SELECT d.doc_id, d.source, d.type,
        COALESCE(json_extract(d.record_json, '$.domain'), ''), d.title,
        d.source_file, d.source_sha256,
        snippet(documents_fts, 1, '[', ']', '...', 24),
        bm25(documents_fts, 8.0, 1.0)
        FROM documents d JOIN documents_fts ON documents_fts.rowid = d.rowid"""
    params = []

    if IDENTIFIER_PATTERN.fullmatch(query):
        sql = select + " JOIN identifiers i ON i.document_rowid = d.rowid WHERE i.identifier = ? COLLATE NOCASE"
        params.append(query)
        kind = "Exact identifier"
    else:
        expression = fts_query(query, phrase=phrase)
        if expression is None:
            return "Full-text phrase" if phrase else "Full-text terms", []
        sql = select + " WHERE documents_fts MATCH ?"
        params.append(expression)
        kind = "Full-text phrase" if phrase else "Full-text terms (AND)"

    if source:
        sql += " AND d.source = ?" if " WHERE " in sql else " WHERE d.source = ?"
        params.append(source)
    if domain:
        sql += (" AND " if " WHERE " in sql else " WHERE ") + "json_extract(d.record_json, '$.domain') = ?"
        params.append(domain)
    if not include_historical:
        sql += (" AND " if " WHERE " in sql else " WHERE ") + "(d.source != 'mitre-attack' OR (COALESCE(json_extract(d.record_json, '$.deprecated'), 0) = 0 AND COALESCE(json_extract(d.record_json, '$.revoked'), 0) = 0))"
    sql += " ORDER BY "
    if IDENTIFIER_PATTERN.fullmatch(query):
        sql += "d.rowid"
    else:
        sql += "bm25(documents_fts, 8.0, 1.0)"
    sql += " LIMIT ?"
    params.append(limit)

    with closing(sqlite3.connect(db_path)) as conn:
        results = conn.execute(sql, params).fetchall()
    return kind, results


def main(argv=None):
    parser = argparse.ArgumentParser(description="Search KRONOS archive")
    parser.add_argument("query")
    parser.add_argument("--source", choices=["nvd", "cwe", "mitre-attack", "owasp"])
    parser.add_argument("--domain", choices=["enterprise-attack", "mobile-attack", "ics-attack"])
    parser.add_argument("--limit", type=int, default=10)
    parser.add_argument("--phrase", action="store_true", help="Require the input words in this exact order")
    parser.add_argument("--include-historical", action="store_true", help="Include deprecated and revoked ATT&CK records")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON for local agents")
    args = parser.parse_args(argv)
    if not 1 <= args.limit <= 100:
        raise SystemExit("Limit must be between 1 and 100")
    if not DB.exists():
        raise SystemExit("Index missing. Run archive/build_index.py")
    try:
        kind, results = search(args.query, args.source, args.limit, args.phrase,
                               args.include_historical, db_path=DB, domain=args.domain)
    except sqlite3.OperationalError as exc:
        raise SystemExit(f"Search error: {exc}")
    if args.json:
        fields = ("id", "source", "type", "domain", "title", "source_file",
                  "source_sha256", "snippet", "score")
        payload = {
            "search_type": kind,
            "result_count": len(results),
            "results": [dict(zip(fields, row)) for row in results],
        }
        print(json.dumps(payload, ensure_ascii=False))
        return
    print(f"\nSearch type: {kind}\nResults: {len(results)}")
    for row in results:
        identifier, source, doc_type, domain, title, path, digest, excerpt, _score = row
        print("\n" + "=" * 70)
        domain_label = f" | {domain}" if domain else ""
        print(f"{identifier} | {source} | {doc_type}{domain_label}\n{title}\n{excerpt or ''}")
        print(f"Source: {path}\nSHA256: {digest}")


if __name__ == "__main__":
    main()
