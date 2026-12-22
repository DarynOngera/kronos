import contextlib
import io
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from archive.search import main, search
from core.retrieval import retrieve


class SearchTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = Path(self.temp.name) / "test.db"
        with contextlib.closing(sqlite3.connect(self.db)) as conn:
            conn.executescript("""
                CREATE TABLE documents (
                  rowid INTEGER PRIMARY KEY, doc_id TEXT NOT NULL, source TEXT NOT NULL,
                  type TEXT NOT NULL, title TEXT NOT NULL, text TEXT NOT NULL,
                  source_file TEXT NOT NULL, source_sha256 TEXT NOT NULL, record_json TEXT NOT NULL);
                CREATE TABLE identifiers (identifier TEXT NOT NULL, document_rowid INTEGER NOT NULL);
                CREATE VIRTUAL TABLE documents_fts USING fts5(title, text, content='documents', content_rowid='rowid', tokenize='unicode61');
                CREATE TRIGGER documents_ai AFTER INSERT ON documents BEGIN
                  INSERT INTO documents_fts(rowid,title,text) VALUES(new.rowid,new.title,new.text);
                END;
            """)
            conn.commit()
        self.add("CVE-2024-12345", "nvd", "vulnerability", "CVE-2024-12345", "SQL injection prevention uses a parameterized query.", ["CVE-2024-12345"])
        self.add("CWE-89", "cwe", "weakness", "SQL Injection", "Improper neutralization in SQL commands.", ["CWE-89"])
        self.add("attack-technique", "mitre-attack", "attack-attack-pattern", "Command and Scripting Interpreter", "Execution using command interpreters.", ["T1059"], domain="enterprise-attack")
        self.add("attack-subtechnique", "mitre-attack", "attack-attack-pattern", "PowerShell", "PowerShell command execution.", ["T1059.001"], domain="enterprise-attack")
        self.add("ws", "owasp", "cheatsheet", "WebSocket Security", "WebSocket security requires origin validation.", [])
        self.add("old-technique", "mitre-attack", "attack-attack-pattern", "Old Technique", "Historical technique.", ["T9999"], deprecated=True)
        self.add("revoked-technique", "mitre-attack", "attack-attack-pattern", "Revoked Technique", "Historical technique.", ["T9998"], revoked=True)

    def tearDown(self):
        self.temp.cleanup()

    def add(self, doc_id, source, kind, title, text, identifiers, **metadata):
        conn = sqlite3.connect(self.db)
        try:
            cur = conn.execute("INSERT INTO documents(doc_id,source,type,title,text,source_file,source_sha256,record_json) VALUES(?,?,?,?,?,?,?,?)",
                               (doc_id, source, kind, title, text, f"staging/{doc_id}.json", "a" * 64, json.dumps(metadata)))
            conn.executemany("INSERT INTO identifiers VALUES (?,?)", [(identifier, cur.lastrowid) for identifier in identifiers])
            conn.commit()
        finally:
            conn.close()

    def ids(self, query, **kwargs):
        return [row[0] for row in search(query, db_path=self.db, **kwargs)[1]]

    def test_exact_cve_cwe_and_attack_identifiers(self):
        self.assertEqual(self.ids("cve-2024-12345"), ["CVE-2024-12345"])
        self.assertEqual(self.ids("CWE-89"), ["CWE-89"])
        self.assertEqual(self.ids("T1059"), ["attack-technique"])

    def test_sql_injection_prevention_multi_term_query(self):
        self.assertIn("CVE-2024-12345", self.ids("SQL injection prevention"))

    def test_parameterized_query_retrieval(self):
        self.assertIn("CVE-2024-12345", self.ids("parameterized query"))

    def test_websocket_security_retrieval(self):
        self.assertEqual(self.ids("WebSocket security", source="owasp")[0], "ws")

    def test_attack_technique_and_subtechnique(self):
        self.assertEqual(self.ids("T1059.001"), ["attack-subtechnique"])
        self.assertIn("attack-technique", self.ids("command interpreter", source="mitre-attack"))

    def test_source_filter(self):
        self.assertEqual(self.ids("SQL injection", source="cwe"), ["CWE-89"])

    def test_deprecated_and_revoked_are_hidden_unless_requested(self):
        self.assertEqual(self.ids("T9999"), [])
        self.assertEqual(self.ids("T9999", include_historical=True), ["old-technique"])
        self.assertEqual(self.ids("T9998"), [])
        self.assertEqual(self.ids("T9998", include_historical=True), ["revoked-technique"])

    def test_injection_like_input_is_data(self):
        self.assertEqual(self.ids('SQL" OR "1"="1'), [])
        self.assertEqual(self.ids('SQL" OR "1"="1', source="cwe"), [])

    def test_missing_or_malformed_identifiers(self):
        self.assertEqual(self.ids("CVE-2024-nope"), [])
        self.assertEqual(self.ids("T1059.01"), [])
        self.assertEqual(self.ids("   "), [])

    def test_retrieval_extracts_embedded_and_multiple_identifiers_first(self):
        trace = retrieve("Compare CVE-2024-12345 with CWE-89 for SQL injection", db_path=self.db)
        self.assertEqual([item.doc_id for item in trace.results[:2]],
                         ["CVE-2024-12345", "CWE-89"])
        self.assertEqual([item.method for item in trace.results[:2]], ["identifier", "identifier"])
        self.assertEqual([item.matched_query for item in trace.results[:2]],
                         ["CVE-2024-12345", "CWE-89"])

    def test_absent_embedded_identifier_does_not_fabricate_result(self):
        trace = retrieve("Explain CVE-2024-99999", db_path=self.db)
        self.assertEqual(trace.results, [])

    def test_retrieval_deduplicates_repeated_identifier(self):
        trace = retrieve("CVE-2024-12345 and CVE-2024-12345", db_path=self.db)
        self.assertEqual([item.doc_id for item in trace.results], ["CVE-2024-12345"])

    def test_identifier_match_coexists_with_keyword_matches(self):
        trace = retrieve("CWE-89 SQL injection", db_path=self.db)
        self.assertEqual(trace.results[0].doc_id, "CWE-89")
        self.assertTrue(any(item.doc_id == "CVE-2024-12345" for item in trace.results))

    def test_missing_index_fails_with_setup_guidance(self):
        missing = Path(self.temp.name) / "missing.db"
        with self.assertRaisesRegex(FileNotFoundError, "archive/build_index.py"):
            retrieve("CWE-89", db_path=missing)

    def test_explicit_phrase_mode_and_provenance(self):
        kind, rows = search("WebSocket security", source="owasp", phrase=True, db_path=self.db)
        self.assertEqual(kind, "Full-text phrase")
        self.assertEqual(rows[0][5], "staging/ws.json")
        self.assertEqual(rows[0][6], "a" * 64)
        self.assertIn("WebSocket", rows[0][7])

    def test_agent_json_output_has_stable_fields_and_provenance(self):
        output = io.StringIO()
        with patch("archive.search.DB", self.db), contextlib.redirect_stdout(output):
            main(["WebSocket security", "--source", "owasp", "--json"])
        payload = json.loads(output.getvalue())
        self.assertEqual(payload["search_type"], "Full-text terms (AND)")
        self.assertEqual(payload["result_count"], 1)
        result = payload["results"][0]
        self.assertEqual(result["id"], "ws")
        self.assertEqual(result["source_file"], "staging/ws.json")
        self.assertEqual(result["source_sha256"], "a" * 64)
        self.assertEqual(result["domain"], "")


if __name__ == "__main__":
    unittest.main()
