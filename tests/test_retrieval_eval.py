import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from benchmarks.retrieval.evaluate import evaluate, read_dataset, render_report


class RetrievalEvaluationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.db = root / "eval.db"
        self.dataset = root / "queries.jsonl"
        with closing(sqlite3.connect(self.db)) as conn:
            conn.executescript("""
                CREATE TABLE documents (
                  rowid INTEGER PRIMARY KEY, doc_id TEXT NOT NULL, source TEXT NOT NULL,
                  type TEXT NOT NULL, title TEXT NOT NULL, text TEXT NOT NULL,
                  source_file TEXT NOT NULL, source_sha256 TEXT NOT NULL, record_json TEXT NOT NULL);
                CREATE TABLE identifiers (identifier TEXT NOT NULL, document_rowid INTEGER NOT NULL);
                CREATE VIRTUAL TABLE documents_fts USING fts5(title, text, content='documents', content_rowid='rowid');
                CREATE TRIGGER documents_ai AFTER INSERT ON documents BEGIN
                  INSERT INTO documents_fts(rowid,title,text) VALUES(new.rowid,new.title,new.text);
                END;
            """)
            doc = conn.execute("INSERT INTO documents(doc_id,source,type,title,text,source_file,source_sha256,record_json) VALUES(?,?,?,?,?,?,?,?)",
                               ("CWE-89", "cwe", "weakness", "SQL injection", "SQL injection weakness", "staging/cwe.xml", "b" * 64, "{}"))
            conn.execute("INSERT INTO identifiers VALUES (?,?)", ("CWE-89", doc.lastrowid))
            conn.commit()
        rows = [
            {"query_id": "id", "query": "CWE-89", "expected_doc_ids": ["CWE-89"], "category": "exact_identifier", "exact_identifier": True},
            {"query_id": "concept", "query": "SQL injection", "expected_doc_ids": ["CWE-89"], "category": "concept", "exact_identifier": False},
            {"query_id": "absent", "query": "CVE-2021-44228", "expected_doc_ids": [], "category": "exact_identifier", "exact_identifier": True, "coverage_status": "missing"},
        ]
        self.dataset.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")

    def tearDown(self):
        self.temp.cleanup()

    def test_metrics_and_coverage_exclusion(self):
        result = evaluate(self.dataset, self.db)
        metrics = result["metrics"]
        self.assertEqual(metrics["evaluated_queries"], 2)
        self.assertEqual(metrics["coverage_missing_queries"], 1)
        self.assertEqual(metrics["recall_at_5"], 1.0)
        self.assertEqual(metrics["recall_at_10"], 1.0)
        self.assertEqual(metrics["mrr"], 1.0)
        self.assertEqual(metrics["exact_identifier_accuracy"], 1.0)
        self.assertIn("Recall@5", render_report(result))

    def test_bad_corpus_label_is_rejected(self):
        content = [json.loads(line) for line in self.dataset.read_text().splitlines()]
        content[0]["expected_doc_ids"] = ["missing-doc"]
        self.dataset.write_text("\n".join(json.dumps(row) for row in content) + "\n")
        with self.assertRaisesRegex(ValueError, "Labeled document is absent"):
            evaluate(self.dataset, self.db)

    def test_dataset_requires_nonempty_labels_unless_coverage_missing(self):
        self.dataset.write_text(json.dumps({"query_id": "bad", "query": "x", "expected_doc_ids": [], "category": "concept", "exact_identifier": False}) + "\n")
        with self.assertRaisesRegex(ValueError, "no labels"):
            read_dataset(self.dataset)


if __name__ == "__main__":
    unittest.main()
