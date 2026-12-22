"""Deterministic Recall/precision baseline for KRONOS SQLite FTS5."""

import argparse
from contextlib import closing
import hashlib
import json
import re
import sqlite3
from pathlib import Path

from archive.search import DB, search

HERE = Path(__file__).resolve().parent
DEFAULT_DATASET = HERE / "queries.jsonl"
DEFAULT_RESULTS = HERE / "latest-results.json"
DEFAULT_REPORT = HERE / "latest-report.md"


def read_dataset(path):
    rows = [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]
    seen = set()
    for row in rows:
        required = {"query_id", "query", "expected_doc_ids", "category", "exact_identifier"}
        missing = required - row.keys()
        if missing:
            raise ValueError(f"{row.get('query_id', '<unknown>')}: missing fields {sorted(missing)}")
        if row["query_id"] in seen:
            raise ValueError(f"Duplicate query_id: {row['query_id']}")
        seen.add(row["query_id"])
        if row.get("coverage_status") == "missing" and row["expected_doc_ids"]:
            raise ValueError(f"Missing-coverage query has labels: {row['query_id']}")
        if row.get("coverage_status") != "missing" and not row["expected_doc_ids"]:
            raise ValueError(f"Evaluated query has no labels: {row['query_id']}")
    return rows


def _unique(values):
    return list(dict.fromkeys(values))


def _validate_corpus_labels(cases, db_path):
    with closing(sqlite3.connect(f"file:{Path(db_path).resolve()}?mode=ro", uri=True)) as conn:
        for case in cases:
            expected = case["expected_doc_ids"]
            if case.get("coverage_status") == "missing":
                if case["exact_identifier"] and conn.execute(
                    "SELECT 1 FROM identifiers WHERE identifier = ? COLLATE NOCASE LIMIT 1",
                    (case["query"],),
                ).fetchone():
                    raise ValueError(f"Coverage label is stale; identifier now exists: {case['query']}")
                continue
            for doc_id in expected:
                found = conn.execute(
                    "SELECT source_file, source_sha256, source, record_json FROM documents WHERE doc_id = ? LIMIT 1",
                    (doc_id,),
                ).fetchone()
                if found is None:
                    raise ValueError(f"Labeled document is absent: {case['query_id']} -> {doc_id}")
                evidence = next((item for item in case.get("label_evidence", [])
                                 if item["doc_id"] == doc_id), None)
                if evidence and (evidence["source_file"], evidence["source_sha256"], evidence["source"]) != found[:3]:
                    raise ValueError(f"Label provenance mismatch: {case['query_id']} -> {doc_id}")
                if found[2] == "mitre-attack":
                    flags = json.loads(found[3])
                    if flags.get("deprecated") or flags.get("revoked"):
                        raise ValueError(f"Historical ATT&CK label is not allowed: {doc_id}")


def evaluate(dataset_path=DEFAULT_DATASET, db_path=DB):
    dataset_bytes = Path(dataset_path).read_bytes()
    cases = read_dataset(dataset_path)
    _validate_corpus_labels(cases, db_path)
    evaluated = []
    coverage = []
    for case in cases:
        expected = _unique(case["expected_doc_ids"])
        if case.get("coverage_status") == "missing":
            coverage.append({"query_id": case["query_id"], "query": case["query"],
                             "reason": "labelled absent from archived corpus"})
            continue
        _kind, rows = search(case["query"], source=case.get("source"), limit=10,
                             phrase=case.get("phrase", False),
                             include_historical=False, db_path=db_path)
        retrieved_rows = []
        seen = set()
        for row in rows:
            doc_id = row[0]
            if doc_id in seen:
                continue
            seen.add(doc_id)
            retrieved_rows.append({"doc_id": doc_id, "source": row[1], "type": row[2],
                                   "domain": row[3], "title": row[4], "score": row[8]})
        retrieved = [row["doc_id"] for row in retrieved_rows]
        relevant = set(expected)
        ranks = [rank for rank, doc_id in enumerate(retrieved, 1) if doc_id in relevant]
        hits5 = len(set(retrieved[:5]) & relevant)
        hits10 = len(set(retrieved[:10]) & relevant)
        query_terms = set(re.findall(r"[\w]+(?:[-'][\w]+)*", case["query"].casefold()))
        diagnostics = {}
        with closing(sqlite3.connect(f"file:{Path(db_path).resolve()}?mode=ro", uri=True)) as conn:
            for doc_id in expected:
                target = conn.execute("SELECT title || ' ' || text FROM documents WHERE doc_id = ? LIMIT 1",
                                      (doc_id,)).fetchone()[0]
                target_terms = set(re.findall(r"[\w]+(?:[-'][\w]+)*", target.casefold()))
                diagnostics[doc_id] = sorted(query_terms - target_terms)
        evaluated.append({
            "query_id": case["query_id"], "query": case["query"],
            "category": case["category"], "exact_identifier": case["exact_identifier"],
            "expected_doc_ids": expected, "retrieved_doc_ids_at_10": retrieved[:10],
            "retrieved": retrieved_rows[:10], "recall_at_5": hits5 / len(relevant),
            "recall_at_10": hits10 / len(relevant), "precision_at_5": hits5 / 5,
            "reciprocal_rank": 1 / ranks[0] if ranks else 0.0,
            "first_relevant_rank": ranks[0] if ranks else None,
            "query_terms_absent_from_expected_documents": diagnostics,
        })

    n = len(evaluated)
    exact_cases = [row for row in evaluated if row["exact_identifier"]]
    exact_correct = sum(bool(row["retrieved_doc_ids_at_10"] and
                             row["retrieved_doc_ids_at_10"][0] in row["expected_doc_ids"])
                        for row in exact_cases)
    with closing(sqlite3.connect(f"file:{Path(db_path).resolve()}?mode=ro", uri=True)) as conn:
        counts = {table: conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
                  for table in ("documents", "identifiers")}
    metrics = {
        "evaluated_queries": n,
        "coverage_missing_queries": len(coverage),
        "recall_at_5": sum(row["recall_at_5"] for row in evaluated) / n if n else 0.0,
        "recall_at_10": sum(row["recall_at_10"] for row in evaluated) / n if n else 0.0,
        "mrr": sum(row["reciprocal_rank"] for row in evaluated) / n if n else 0.0,
        "precision_at_5": sum(row["precision_at_5"] for row in evaluated) / n if n else 0.0,
        "exact_identifier_accuracy": exact_correct / len(exact_cases) if exact_cases else 0.0,
        "exact_identifier_queries": len(exact_cases),
        "exact_identifier_correct": exact_correct,
    }
    return {
        "benchmark": "KRONOS SQLite FTS5 retrieval baseline",
        "cutoff": 10,
        "dataset_sha256": hashlib.sha256(dataset_bytes).hexdigest(),
        "corpus_counts": counts,
        "metrics": metrics,
        "coverage_cases": coverage,
        "queries": evaluated,
    }


def render_report(result):
    m = result["metrics"]
    lines = [
        "# KRONOS retrieval benchmark baseline", "",
        "This report evaluates the existing SQLite FTS5 engine. It does not tune ranking.", "",
        "## Reproduction", "",
        "```sh", "python3 -m benchmarks.retrieval.evaluate", "```", "",
        "Default run output is written to `latest-results.json` and `latest-report.md`; the versioned baseline files are left untouched.", "",
        f"Dataset SHA-256: `{result['dataset_sha256']}`", "",
        "## Corpus and coverage", "",
        f"Indexed documents: {result['corpus_counts']['documents']:,}",
        f"Identifier mappings: {result['corpus_counts']['identifiers']:,}",
        f"Labeled queries evaluated: {m['evaluated_queries']}",
        f"Queries explicitly marked absent from corpus: {m['coverage_missing_queries']}",
        "Absent-coverage cases are excluded from retrieval metrics. ATT&CK historical records are excluded by the search default.", "",
        "## Baseline metrics", "",
        "| Metric | Score |", "|---|---:|",
        f"| Recall@5 | {m['recall_at_5']:.4f} |",
        f"| Recall@10 | {m['recall_at_10']:.4f} |",
        f"| MRR | {m['mrr']:.4f} |",
        f"| Precision@5 | {m['precision_at_5']:.4f} |",
        f"| Exact identifier accuracy | {m['exact_identifier_accuracy']:.4f} ({m['exact_identifier_correct']}/{m['exact_identifier_queries']}) |", "",
        "Metrics are macro averages over evaluated queries. Precision@5 divides by 5, including when fewer than five records are returned. Duplicate database rows with the same `doc_id` are collapsed because labels identify archived documents by `doc_id`.", "",
        "## Poor retrieval cases", "",
    ]
    weak = [row for row in result["queries"] if row["recall_at_10"] < 1.0]
    if weak:
        for row in weak:
            shown = ", ".join(row["retrieved_doc_ids_at_10"][:5]) or "(no results)"
            missed = ", ".join(sorted(set(row["expected_doc_ids"]) - set(row["retrieved_doc_ids_at_10"])))
            absent = sorted(set(term for terms in row["query_terms_absent_from_expected_documents"].values() for term in terms))
            cause = ("literal AND terms absent from target text: " + ", ".join(f"`{term}`" for term in absent)) if absent else "target contains all query terms but fell below rank 10"
            lines.append(f"- **{row['query']}** — Recall@10 {row['recall_at_10']:.2f}; missed `{missed}`. Top retrieved IDs: `{shown}`. Likely cause under current lexical AND matching: {cause}.")
    else:
        lines.append("No labeled document was missed at rank 10. Queries with relevant documents below rank 5 are listed below as ranking weaknesses.")
    late = [row for row in result["queries"] if row["first_relevant_rank"] and row["first_relevant_rank"] > 5]
    if late:
        lines.extend(["", "Relevant result below rank 5:"])
        lines.extend(f"- **{row['query']}** — first relevant rank {row['first_relevant_rank']}." for row in late)
    lines.extend(["", "## Interpretation and limitations", "",
                  "This is a fixed, manually labeled 40-query baseline, not a representative estimate of all KRONOS use. Lexical AND matching can miss paraphrases when their words do not overlap; frequent terms and lengthy source text can also affect BM25 ordering. Labels identify target records based on their archived titles/content and are traceable in `queries.jsonl` through title, source path, and SHA-256 evidence.", "",
                  "Known absent CVEs are tracked separately as corpus coverage and do not count as retrieval misses. No retrieval changes were made for this benchmark.", ""])
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, default=DEFAULT_DATASET)
    parser.add_argument("--db", type=Path, default=DB)
    parser.add_argument("--results", type=Path, default=DEFAULT_RESULTS)
    parser.add_argument("--report", type=Path, default=DEFAULT_REPORT)
    args = parser.parse_args(argv)
    result = evaluate(args.dataset, args.db)
    args.results.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    args.report.write_text(render_report(result), encoding="utf-8")
    print(json.dumps(result["metrics"], indent=2))
    print(f"Wrote {args.results} and {args.report}")


if __name__ == "__main__":
    main()
