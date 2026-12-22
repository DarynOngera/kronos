import hashlib
import json
import sqlite3
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from contextlib import contextmanager

from core.wiki import initialize, ingest_archive, ingest_file, lint
from core.wiki import WikiError
import core.wiki as wiki_module
from workflows.wiki import retrieve_wiki, query_wiki, synthesize_records
from workflows.rag import parse_and_validate_response


class WikiTests(unittest.TestCase):
    @contextmanager
    def connection(self):
        conn = sqlite3.connect(self.db)
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / "wiki"
        self.db = Path(self.temp.name) / "archive.db"
        self.archive = Path(self.temp.name) / "archive"
        source = self.archive / "normalized" / "cwe" / "snapshot" / "cwe.json"
        source.parent.mkdir(parents=True)
        source.write_text("archived source", encoding="utf-8")
        self.digest = hashlib.sha256(source.read_bytes()).hexdigest()
        with self.connection() as conn:
            conn.executescript("""CREATE TABLE documents(rowid INTEGER PRIMARY KEY,doc_id TEXT,source TEXT,type TEXT,title TEXT,text TEXT,source_file TEXT,source_sha256 TEXT,record_json TEXT);
                CREATE TABLE identifiers(identifier TEXT,document_rowid INTEGER);
                CREATE VIRTUAL TABLE documents_fts USING fts5(title,text,content='documents',content_rowid='rowid');""")
            record = {"text": "Improper neutralization of SQL query input.", "external_ids": ["CWE-89"]}
            conn.execute("INSERT INTO documents VALUES(1,?,?,?,?,?,?,?,?)", (
                "CWE-89", "cwe", "weakness", "SQL Injection", record["text"],
                "normalized/cwe/snapshot/cwe.json", self.digest, json.dumps(record)))
            conn.execute("INSERT INTO documents_fts(rowid,title,text) VALUES(1,?,?)", ("SQL Injection", record["text"]))
        initialize(self.root, git=False)

    def add_record(self, rowid, doc_id, source, doc_type, title, text, source_file, record):
        digest = hashlib.sha256((source_file + doc_id).encode()).hexdigest()
        with self.connection() as conn:
            conn.execute("INSERT INTO documents VALUES(?,?,?,?,?,?,?,?,?)", (rowid, doc_id, source,
                         doc_type, title, text, source_file, digest, json.dumps(record)))
            conn.execute("INSERT INTO documents_fts(rowid,title,text) VALUES(?,?,?)", (rowid, title, text))
        return digest

    def tearDown(self):
        self.temp.cleanup()

    def test_ingestion_is_idempotent_and_preserves_provenance_and_links(self):
        first = ingest_archive(self.root, db_path=self.db, source="cwe", limit=1, commit=False)
        second = ingest_archive(self.root, db_path=self.db, source="cwe", limit=1, commit=False)
        self.assertEqual(first["scanned"], 1)
        self.assertEqual(second["scanned"], 0)
        page = self.root / "weaknesses" / "CWE-89.md"
        self.assertTrue(page.exists())
        text = page.read_text()
        self.assertIn(self.digest, text)
        self.assertIn("normalized/cwe/snapshot/cwe.json", text)
        self.assertIn("Normalized source text (verbatim)", text)
        self.assertIn('entity_type: "weakness"', text)

    def test_bounded_source_ingestion_resumes_from_checkpoint(self):
        self.add_record(2, "CWE-20", "cwe", "weakness", "Input Validation", "Input validation.",
                        "normalized/cwe/snapshot/cwe.json", {"text": "Input validation."})
        first = ingest_archive(self.root, db_path=self.db, source="cwe", limit=1, commit=False)
        second = ingest_archive(self.root, db_path=self.db, source="cwe", limit=1, commit=False)
        third = ingest_archive(self.root, db_path=self.db, source="cwe", limit=1, commit=False)
        self.assertEqual([first["scanned"], second["scanned"], third["scanned"]], [1, 1, 0])
        state = wiki_module.load_state(self.root)
        self.assertEqual(len(state["records"]), 2)
        self.assertEqual(wiki_module.status(self.root, self.db)["pending_new_rows"]["cwe"], 0)
        self.assertIn("weaknesses/CWE-89.md", (self.root / "index.md").read_text())

    def test_wiki_query_retrieval_and_citation(self):
        ingest_archive(self.root, db_path=self.db, source="cwe", limit=1, commit=False)
        found = retrieve_wiki("SQL injection weakness", root=self.root)
        self.assertEqual(found["pages"][0]["path"], "weaknesses/CWE-89.md")
        result = query_wiki("SQL injection", root=self.root, source="cwe", db_path=self.db,
            commit_log=False, model_chat=lambda *a, **k: {
            "response": json.dumps({"summary":"", "claims":[{"classification":"Verified reference",
                "claim":"SQL injection weakness.", "supporting_evidence":["wiki:weaknesses/CWE-89.md#" +
                hashlib.sha256((self.root / "weaknesses/CWE-89.md").read_text().encode()).hexdigest()[:12]],
                "confidence":"high", "confidence_explanation":"Source page", "impact_assessment":"unknown",
                "remediation":"n/a", "cvss":None}], "uncertainties":[]}), "model":"mock", "metrics":{}})
        self.assertTrue(result["wiki_retrieval"]["pages"])

    def test_user_source_duplicate_ingestion(self):
        file = Path(self.temp.name) / "notes.md"
        file.write_text("research note", encoding="utf-8")
        a = ingest_file(self.root, file, commit=False)
        b = ingest_file(self.root, file, commit=False)
        self.assertTrue(a["changed"])
        self.assertFalse(b["changed"])

    def test_deleted_user_source_is_reported_but_preserved(self):
        file = Path(self.temp.name) / "user-research.md"
        file.write_text("User research source", encoding="utf-8")
        result = ingest_file(self.root, file, commit=False)
        file.unlink()
        lint_result = lint(self.root, db_path=self.db)
        self.assertTrue((self.root / result["page"]).exists())
        self.assertTrue(any(item["kind"] == "user_source_missing" for item in lint_result["warnings"]))

    def test_changed_source_is_snapshotted_before_update(self):
        ingest_archive(self.root, db_path=self.db, source="cwe", limit=1, commit=False)
        new_hash = "a" * 64
        with self.connection() as conn:
            item = {"text": "Changed definition of SQL query input weakness.", "external_ids": ["CWE-89"]}
            conn.execute("UPDATE documents SET text=?,source_sha256=?,record_json=? WHERE doc_id='CWE-89'",
                         (item["text"], new_hash, json.dumps(item)))
        ingest_archive(self.root, db_path=self.db, ids=["CWE-89"], limit=1, commit=False)
        history = list((self.root / ".history" / "weaknesses" / "CWE-89").glob("*.md"))
        self.assertEqual(len(history), 1)
        self.assertIn(self.digest, history[0].read_text())
        self.assertIn(new_hash, (self.root / "weaknesses" / "CWE-89.md").read_text())

    def test_synthesis_keeps_conflict_as_unresolved_suggestion(self):
        def synth(_source, records, **_kwargs):
            return "SQL injection synthesis", {
                "summary": "Separate synthesis.",
                "claims": [{"kind": "inference", "text": "Use parameter binding.",
                            "source_ids": [records[0][1]["doc_id"]]}],
                "unverified": ["No target code was examined."]}, [{
                    "existing_claim": "Claim A", "new_claim": "Claim B",
                    "source_ids": [records[0][1]["doc_id"]]}]
        result = ingest_archive(self.root, db_path=self.db, source="cwe", limit=1,
                                synthesize=True, batch_size=1, synthesizer=synth, commit=False)
        self.assertIsNotNone(result["synthesis_page"])
        page = (self.root / result["synthesis_page"]).read_text()
        self.assertIn("Potential conflicts (unresolved suggestions)", page)
        self.assertIn("Suggestion, not adjudicated", page)
        self.assertIn("source_ids", page)

    def test_changed_synthesis_sources_supersede_previous_page(self):
        def synth(_source, records, **_kwargs):
            return "SQL synthesis", {"summary": "Updated synthesis.", "claims": [], "unverified": []}, []
        first = ingest_archive(self.root, db_path=self.db, ids=["CWE-89"], limit=1,
                               synthesize=True, batch_size=1, synthesizer=synth, commit=False)
        old_path = first["synthesis_page"]
        with self.connection() as conn:
            conn.execute("UPDATE documents SET source_sha256=? WHERE doc_id='CWE-89'", ("c" * 64,))
        second = ingest_archive(self.root, db_path=self.db, ids=["CWE-89"], limit=1,
                                synthesize=True, batch_size=1, synthesizer=synth, commit=False)
        self.assertNotEqual(old_path, second["synthesis_page"])
        old_metadata, _ = wiki_module.parse_frontmatter((self.root / old_path).read_text())
        self.assertEqual(old_metadata["status"], "superseded")
        self.assertEqual(old_metadata["superseded_by"], second["synthesis_page"])

    def test_wiki_git_init_refuses_parent_repository(self):
        parent = Path(self.temp.name) / "parent"
        parent.mkdir()
        subprocess.run(["git", "init", str(parent)], check=True, capture_output=True)
        nested = parent / "wiki"
        with self.assertRaisesRegex(WikiError, "parent repository"):
            initialize(nested)

    def test_wiki_commit_skips_parent_repository_without_failing_ingestion(self):
        parent = Path(self.temp.name) / "repo"
        parent.mkdir()
        subprocess.run(["git", "init", str(parent)], check=True, capture_output=True)
        nested = parent / "wiki"
        nested.mkdir()
        (nested / "page.md").write_text("local wiki content\n")
        with self.assertWarnsRegex(RuntimeWarning, "not an independent Git repository"):
            committed = wiki_module._git_commit(nested, ["page.md"], "test")
        self.assertFalse(committed)
        self.assertFalse((parent / ".git" / "index").exists())

    def test_llm_conflict_lint_returns_suggestions_without_modifying_pages(self):
        def synth(_source, records, **_kwargs):
            return "Review conflict", {"summary": "Two claims differ.", "claims": [],
                "unverified": []}, [{"existing_claim": "A", "new_claim": "B",
                                     "source_ids": [records[0][1]["doc_id"]]}]
        output = ingest_archive(self.root, db_path=self.db, source="cwe", limit=1,
                                synthesize=True, batch_size=1, synthesizer=synth, commit=False)
        page = self.root / output["synthesis_page"]
        before = hashlib.sha256(page.read_bytes()).hexdigest()
        with patch("core.ollama_client.chat", return_value={"response": '{"suggestions": [{"kind":"possible_conflict","page":"x.md","explanation":"review","source_ids":["CWE-89"]}]}' }):
            result = lint(self.root, db_path=self.db, llm=True)
        after = hashlib.sha256(page.read_bytes()).hexdigest()
        self.assertEqual(before, after)
        self.assertTrue(any(item["kind"] == "llm_suggestion" for item in result["suggestions"]))
        self.assertTrue(any(item["kind"] == "unresolved_conflict_suggestions" for item in result["suggestions"]))

    def test_lint_detects_broken_link(self):
        (self.root / "concepts" / "broken.md").write_text("[missing](absent.md)\n", encoding="utf-8")
        result = lint(self.root, db_path=self.db)
        self.assertTrue(any(item["kind"] == "broken_link" for item in result["errors"]))

    def test_lint_ignores_markdown_links_inside_verbatim_source_quotes(self):
        page = self.root / "concepts" / "quoted.md"
        page.write_text("# Source quote\n\n> A literal [source link]( t ) copied verbatim.\n", encoding="utf-8")
        result = lint(self.root, db_path=self.db)
        self.assertFalse(any(item["kind"] == "broken_link" and item["page"] == "concepts/quoted.md"
                             for item in result["errors"]))

    def test_lint_detects_malformed_frontmatter_and_missing_hash(self):
        page = self.root / "concepts" / "bad.md"
        page.write_text('---\npage_type: "source_record"\nsource_records: [bad\n---\n',
                        encoding="utf-8")
        missing_hash = self.root / "concepts" / "no-hash.md"
        missing_hash.write_text('---\npage_type: "source_record"\nsource_records: '
                                '[{"doc_id":"CWE-89","source":"cwe","source_path":"x",'
                                '"source_sha256":"bad"}]\n---\n', encoding="utf-8")
        result = lint(self.root, db_path=self.db)
        self.assertTrue(any(item["kind"] == "invalid_frontmatter" for item in result["errors"]))
        self.assertTrue(any(item["kind"] == "missing_provenance" for item in result["errors"]))
        self.assertTrue(any(item["kind"] == "missing_or_invalid_source_hash" for item in result["errors"]))

    def test_lint_detects_duplicate_identifier_pages(self):
        ingest_archive(self.root, db_path=self.db, source="cwe", limit=1, commit=False)
        source_page = self.root / "weaknesses" / "CWE-89.md"
        duplicate = self.root / "concepts" / "duplicate.md"
        duplicate.write_text(source_page.read_text(), encoding="utf-8")
        result = lint(self.root, db_path=self.db)
        self.assertTrue(any(item["kind"] == "duplicate_identifier" and
                            item["identifier"] == "CWE-89" for item in result["errors"]))

    def test_lint_detects_source_file_hash_change(self):
        ingest_archive(self.root, db_path=self.db, source="cwe", limit=1, commit=False)
        archived = self.archive / "normalized/cwe/snapshot/cwe.json"
        archived.write_text("changed archived bytes", encoding="utf-8")
        with patch.object(wiki_module, "ROOT", Path(self.temp.name)):
            result = lint(self.root, db_path=self.db)
        self.assertTrue(any(item["kind"] == "archived_file_hash_mismatch" for item in result["warnings"]))

    def test_missing_db_source_is_reported_but_page_is_retained(self):
        ingest_archive(self.root, db_path=self.db, source="cwe", limit=1, commit=False)
        with self.connection() as conn:
            conn.execute("DELETE FROM documents WHERE doc_id='CWE-89'")
        with patch.object(wiki_module, "ROOT", Path(self.temp.name)):
            result = lint(self.root, db_path=self.db)
        self.assertTrue((self.root / "weaknesses/CWE-89.md").exists())
        self.assertTrue(any(item["kind"] == "stale_source_record_missing" for item in result["warnings"]))

    def test_deleted_archive_snapshot_is_reported_but_not_removed_from_wiki(self):
        ingest_archive(self.root, db_path=self.db, source="cwe", limit=1, commit=False)
        archived = self.archive / "normalized/cwe/snapshot/cwe.json"
        archived.unlink()
        with patch.object(wiki_module, "ROOT", Path(self.temp.name)):
            result = lint(self.root, db_path=self.db)
        self.assertTrue((self.root / "weaknesses/CWE-89.md").exists())
        self.assertTrue(any(item["kind"] == "archived_file_missing" for item in result["warnings"]))

    def test_interrupted_synthesis_batch_retries_without_duplicate_page(self):
        def fail(*_args, **_kwargs):
            raise RuntimeError("simulated interruption")
        with self.assertRaisesRegex(RuntimeError, "simulated interruption"):
            ingest_archive(self.root, db_path=self.db, source="cwe", ids=["CWE-89"],
                           limit=1, synthesize=True, batch_size=1, synthesizer=fail, commit=False)
        self.assertEqual(len(list(self.root.glob("weaknesses/CWE-89.md"))), 1)
        def succeed(_source, _records, **_kwargs):
            return "Recovered synthesis", {"summary": "Recovered", "claims": [], "unverified": []}, []
        output = ingest_archive(self.root, db_path=self.db, source="cwe", ids=["CWE-89"],
                                limit=1, synthesize=True, batch_size=1,
                                synthesizer=succeed, commit=False)
        self.assertEqual(output["scanned"], 1)
        self.assertTrue(output["synthesis_page"])
        self.assertEqual(len(list(self.root.glob("weaknesses/CWE-89.md"))), 1)

    def test_synthesis_cross_source_rejected_before_any_record_write(self):
        record = {"text": "Parameterize SQL statements."}
        self.add_record(2, "sql-guide", "owasp", "cheatsheet", "SQL Guide",
                        "Parameterize SQL statements.", "normalized/owasp/sql.html", record)
        with self.assertRaisesRegex(WikiError, "no records were ingested"):
            ingest_archive(self.root, db_path=self.db, ids=["CWE-89", "sql-guide"],
                           limit=2, synthesize=True, batch_size=2, commit=False)
        self.assertFalse((self.root / "weaknesses/CWE-89.md").exists())
        self.assertFalse((self.root / "concepts/sql-guide.md").exists())

    def test_source_filter_applies_to_exact_id_ingestion(self):
        self.add_record(2, "CWE-89", "owasp", "cheatsheet", "Other source", "Other text",
                        "normalized/owasp/other.html", {"text": "Other text"})
        result = ingest_archive(self.root, db_path=self.db, source="cwe", ids=["CWE-89"],
                                limit=5, commit=False)
        self.assertEqual(result["scanned"], 1)
        self.assertEqual(len(wiki_module.load_state(self.root)["records"]), 1)
        self.assertEqual(wiki_module.status(self.root, self.db)["pending_new_rows"]["cwe"], 0)

    def test_deprecated_and_revoked_objects_keep_explicit_status(self):
        record = {"text": "Historical technique.", "external_ids": ["T9001"], "deprecated": True}
        self.add_record(2, "attack-pattern-old", "mitre-attack", "attack-attack-pattern",
                        "Old Technique", "Historical technique.", "normalized/attack/domain.json", record)
        ingest_archive(self.root, db_path=self.db, ids=["attack-pattern-old"], limit=1, commit=False)
        page = next(self.root.glob("techniques/T9001-*.md"))
        self.assertIn('status: "deprecated"', page.read_text())
        self.assertIn('entity_type: "technique"', page.read_text())
        self.assertEqual(retrieve_wiki("Historical technique", root=self.root)["pages"], [])
        self.assertEqual(len(retrieve_wiki("Historical technique", root=self.root,
                                           include_historical=True)["pages"]), 1)
        revoked = {"text": "Revoked tool record.", "revoked": True}
        self.add_record(3, "tool-revoked", "mitre-attack", "attack-tool", "Revoked Tool",
                        "Revoked tool record.", "normalized/attack/domain.json", revoked)
        ingest_archive(self.root, db_path=self.db, ids=["tool-revoked"], limit=1, commit=False)
        revoked_page = self.root / wiki_module.load_state(self.root)["doc_pages"]["tool-revoked"][0]
        self.assertIn('status: "revoked"', revoked_page.read_text())

    def test_attack_relationship_uses_relationship_page_type(self):
        record = {"text": "A uses B.", "relationship": ["uses", "malware--source", "attack-pattern--target"]}
        self.add_record(2, "relationship--sample", "mitre-attack", "attack-relationship",
                        "Relationship", "A uses B.", "normalized/attack/domain.json", record)
        ingest_archive(self.root, db_path=self.db, ids=["relationship--sample"], limit=1, commit=False)
        page = next(self.root.glob("relationships/*.md"))
        self.assertIn('entity_type: "relationship"', page.read_text())
        self.add_record(3, "malware--source", "mitre-attack", "attack-malware", "Source malware",
                        "Source malware entity.", "normalized/attack/domain.json", {"text": "Source malware entity."})
        self.add_record(4, "attack-pattern--target", "mitre-attack", "attack-attack-pattern", "Target technique",
                        "Target technique entity.", "normalized/attack/domain.json", {"text": "Target technique entity."})
        ingest_archive(self.root, db_path=self.db, ids=["malware--source", "attack-pattern--target"],
                       limit=2, commit=False)
        page_text = page.read_text()
        self.assertIn("../entities/", page_text)
        self.assertIn("../techniques/", page_text)

    def test_verified_reference_requires_archive_or_source_record_wiki_page(self):
        raw = json.dumps({"summary": "", "claims": [{"classification": "Verified reference",
            "claim": "A source fact.", "supporting_evidence": ["wiki:weaknesses/CWE-89.md#abc"],
            "confidence": "high", "confidence_explanation": "Cited source page",
            "impact_assessment": "unknown", "remediation": "n/a", "cvss": None}],
            "uncertainties": []})
        accepted = parse_and_validate_response(raw, {"wiki:weaknesses/CWE-89.md#abc"},
                                               {"wiki:weaknesses/CWE-89.md#abc": "wiki_source"})
        self.assertEqual(accepted["claims"][0]["classification"], "Verified reference")
        declined = parse_and_validate_response(raw, {"wiki:concepts/synthesis.md#abc"},
                                               {"wiki:concepts/synthesis.md#abc": "wiki"})
        self.assertEqual(declined["claims"][0]["classification"], "Unverified")

    def test_malformed_ollama_synthesis_response_is_rejected(self):
        row = (1, "CWE-89", "cwe", "weakness", "SQL Injection", "text",
               "snapshot.xml", self.digest, "{}")
        metadata = {"doc_id": "CWE-89", "source": "cwe", "source_sha256": self.digest,
                    "record": {"text": "source text"}}
        with unittest.mock.patch("core.ollama_client.chat", return_value={"response": "{bad"}):
            with self.assertRaisesRegex(ValueError, "malformed synthesis JSON"):
                synthesize_records("cwe", [(row, metadata, "weaknesses/CWE-89.md")])


if __name__ == "__main__":
    unittest.main()
