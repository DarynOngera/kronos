import json
import io
import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import MagicMock, patch
import urllib.error

from core.ollama_client import (ModelUnavailable, OllamaUnavailable, chat,
                                installed_models, select_model)
from core.retrieval import retrieve
from pentest_ai.__main__ import main as cli_main
from workflows.rag import (ModelOutputError, assemble_context,
                           parse_and_validate_response, run_rag)


class RagPipelineTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = Path(self.temp.name) / "rag.db"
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
            conn.commit()
        self.add("CWE-89", "cwe", "SQL Injection", "Improper neutralization of SQL query input.", ["CWE-89"])
        self.add("sql-cheatsheet", "owasp", "SQL Injection Prevention", "Use parameterized queries to prevent SQL injection.", [])
        self.add("xss-doc", "owasp", "Cross Site Scripting Prevention", "Encode untrusted output to prevent script injection in browsers.", [])
        self.add("attack-active", "mitre-attack", "PowerShell", "PowerShell command execution technique.", ["T1059.001"], domain="enterprise-attack")
        self.add("attack-old", "mitre-attack", "Old PowerShell technique", "PowerShell historical technique.", ["T9999"], revoked=True)
        self.add("CWE-999", "cwe", "Long weakness reference", "SQL weakness details. " * 1000, ["CWE-999"])
        self.add("same-attack", "mitre-attack", "Duplicate technique", "Enterprise technique.", ["T8888"], domain="enterprise-attack", source_sha="1" * 64)
        self.add("same-attack", "mitre-attack", "Duplicate technique", "Mobile technique.", ["T8888"], domain="mobile-attack", source_sha="2" * 64)

    def tearDown(self):
        self.temp.cleanup()

    def add(self, doc_id, source, title, text, ids, *, source_sha="c" * 64, **meta):
        with closing(sqlite3.connect(self.db)) as conn:
            cur = conn.execute("INSERT INTO documents(doc_id,source,type,title,text,source_file,source_sha256,record_json) VALUES(?,?,?,?,?,?,?,?)",
                               (doc_id, source, "test", title, text, f"archive/{doc_id}.json", source_sha, json.dumps(meta)))
            conn.executemany("INSERT INTO identifiers VALUES (?,?)", [(identifier, cur.lastrowid) for identifier in ids])
            conn.commit()

    def valid_response(self, citation="CWE-89"):
        return json.dumps({
            "summary": "The archive reference describes SQL injection.",
            "claims": [{"classification": "Verified reference", "claim": "CWE-89 describes SQL injection.",
                        "supporting_evidence": [citation], "confidence": "high",
                        "confidence_explanation": "The cited record states this directly.",
                        "impact_assessment": "Depends on application context.",
                        "remediation": "Use parameterized queries.", "cvss": None}],
            "uncertainties": [],
        })

    def mock_model(self, prompt, **kwargs):
        return {"model": "mock", "response": self.valid_response(), "metrics": {"elapsed_seconds": 0.01}}

    def test_expansion_recovers_synonym_and_preserves_trace(self):
        trace = retrieve("prevent browser script injection", db_path=self.db)
        self.assertEqual(trace.results[0].doc_id, "xss-doc")
        self.assertEqual(trace.results[0].method, "expansion")
        self.assertIn("cross site scripting", trace.expanded_queries)

    def test_question_prefix_is_removed_for_retrieval(self):
        trace = retrieve("Explain SQL injection prevention", db_path=self.db)
        self.assertEqual(trace.processed_query, "SQL injection prevention")
        self.assertIn("CWE-89", [item.doc_id for item in trace.results])
        self.assertFalse(trace.fallback_used)

    def test_fallback_uses_a_literal_term_when_and_query_misses(self):
        trace = retrieve("noexactmatch powershell qwerty", db_path=self.db)
        self.assertTrue(trace.fallback_used)
        self.assertEqual(trace.results[0].doc_id, "attack-active")
        self.assertEqual(trace.results[0].method, "fallback")

    def test_source_domain_and_historical_filters(self):
        self.assertEqual([item.doc_id for item in retrieve("CWE-89", source="cwe", db_path=self.db).results], ["CWE-89"])
        self.assertEqual(retrieve("T1059.001", source="mitre-attack", domain="enterprise-attack", db_path=self.db).results[0].doc_id, "attack-active")
        self.assertEqual(retrieve("T9999", db_path=self.db).results, [])

    def test_duplicate_attack_document_ids_receive_disambiguated_citations(self):
        trace = retrieve("T8888", db_path=self.db)
        self.assertEqual({item.domain for item in trace.results}, {"enterprise-attack", "mobile-attack"})
        self.assertEqual(len({item.citation_id for item in trace.results}), 2)
        self.assertTrue(all(item.citation_id.startswith("same-attack#") for item in trace.results))

    def test_context_budget_is_enforced_and_sources_are_traceable(self):
        trace = retrieve("CWE-89", db_path=self.db)
        _context, info = assemble_context("SQL injection", trace, role="security",
                                           max_context_tokens=500, db_path=self.db)
        self.assertLessEqual(info["estimated_tokens"], info["context_budget_tokens"])
        self.assertEqual(info["included_sources"][0]["citation_id"], "CWE-89")
        self.assertEqual(info["included_sources"][0]["source_sha256"], "c" * 64)

    def test_context_selection_prefers_exact_title_match(self):
        trace = retrieve("Explain SQL injection prevention", db_path=self.db)
        _context, info = assemble_context("Explain SQL injection prevention", trace,
                                           role="security", max_context_tokens=500,
                                           db_path=self.db)
        self.assertEqual(info["included_sources"][0]["citation_id"], "sql-cheatsheet")

    def test_context_skips_weak_single_term_fallbacks(self):
        trace = retrieve("obscure qwerty powershell", db_path=self.db)
        self.assertTrue(trace.fallback_used)
        _context, info = assemble_context("obscure qwerty powershell", trace,
                                           role="security", db_path=self.db)
        self.assertEqual(info["included_sources"], [])
        self.assertEqual(info["omitted_sources"][0]["reason"], "weak fallback relevance")

    def test_user_evidence_has_context_priority(self):
        trace = retrieve("SQL injection", db_path=self.db)
        evidence = {"sha256": "d" * 64, "source": "assessment.json", "data": {"observed": "x" * 1000}}
        _context, info = assemble_context("SQL injection", trace, role="security",
                                           user_evidence=evidence, max_context_tokens=220,
                                           db_path=self.db)
        self.assertEqual(info["included_sources"][0]["kind"], "user_assessment_evidence")
        self.assertTrue(info["included_sources"][0]["truncated"])
        self.assertLessEqual(info["estimated_tokens"], 220)

    def test_long_document_is_truncated_into_budget_instead_of_lost(self):
        trace = retrieve("CWE-999", db_path=self.db)
        _context, info = assemble_context("CWE-999", trace, role="security",
                                           max_context_tokens=220, db_path=self.db)
        self.assertEqual(info["included_sources"][0]["citation_id"], "CWE-999")
        self.assertTrue(info["included_sources"][0]["truncated"])
        self.assertLessEqual(info["estimated_tokens"], 220)

    def test_rag_call_passes_context_and_returns_citation_trace(self):
        result = run_rag("CWE-89", db_path=self.db, model_chat=self.mock_model)
        self.assertEqual(result["model"], "mock")
        self.assertEqual(result["response"]["claims"][0]["classification"], "Verified reference")
        self.assertIn("CWE-89", result["response"]["claims"][0]["supporting_evidence"])
        self.assertEqual(result["context_trace"]["included_sources"][0]["citation_id"], "CWE-89")
        self.assertIn("1 security claim(s)", result["response"]["summary"])
        self.assertNotIn("SQL injection", result["response"]["summary"])

    def test_missing_sources_are_explicit(self):
        def empty_model(prompt, **kwargs):
            self.assertIn("no source documents fit", prompt)
            return {"model": "mock", "response": json.dumps({"summary": "No archive evidence was retrieved.", "claims": [], "uncertainties": ["No source matched."]}), "metrics": {}}
        result = run_rag("zxcvbn qwerty blahblah", db_path=self.db, model_chat=empty_model)
        self.assertEqual(result["context_trace"]["included_sources"], [])
        self.assertEqual(result["response"]["claims"], [])

    def test_malformed_json_is_rejected(self):
        with self.assertRaises(ModelOutputError):
            parse_and_validate_response("not json", {"CWE-89"})

    def test_rag_preserves_inference_metrics_when_model_json_is_malformed(self):
        with self.assertRaises(ModelOutputError) as raised:
            run_rag("rare unsupported query", db_path=self.db, limit=1,
                    model_chat=lambda *_args, **_kwargs: {"response": "{}", "model": "mock",
                                                           "metrics": {"elapsed_seconds": 1.25,
                                                                       "eval_count": 9}})
        self.assertEqual(raised.exception.metrics["elapsed_seconds"], 1.25)
        self.assertEqual(raised.exception.model, "mock")

    def test_unsupported_claim_citation_is_downgraded(self):
        parsed = parse_and_validate_response(self.valid_response("made-up-id"), {"CWE-89"})
        claim = parsed["claims"][0]
        self.assertEqual(claim["classification"], "Unverified")
        self.assertEqual(claim["supporting_evidence"], [])
        self.assertIsNone(claim["cvss"])
        self.assertTrue(parsed["citation_validation"]["issues"])

    def test_observed_classification_needs_user_evidence_source(self):
        response = json.loads(self.valid_response())
        response["claims"][0]["classification"] = "Observed"
        parsed = parse_and_validate_response(json.dumps(response), {"CWE-89"}, {"CWE-89": "archive"})
        self.assertEqual(parsed["claims"][0]["classification"], "Unverified")

    def test_observed_claim_with_user_evidence_citation_is_preserved(self):
        response = json.loads(self.valid_response("user:abc"))
        response["claims"][0]["classification"] = "Observed"
        parsed = parse_and_validate_response(json.dumps(response), {"user:abc"},
                                             {"user:abc": "user_assessment_evidence"})
        self.assertEqual(parsed["claims"][0]["classification"], "Observed")

    def test_missing_model_fields_are_rejected(self):
        with self.assertRaises(ModelOutputError):
            parse_and_validate_response(json.dumps({"summary": "x", "claims": [{"claim": "x"}]}), set())

    def test_ollama_unavailable_is_clear(self):
        with patch("core.ollama_client.urllib.request.urlopen", side_effect=urllib.error.URLError("offline")):
            with self.assertRaises(OllamaUnavailable):
                installed_models()

    def test_model_unavailable_is_clear(self):
        with patch("core.ollama_client.installed_models", return_value=[]):
            with self.assertRaises(ModelUnavailable):
                select_model("general")

    def test_ollama_request_uses_context_and_unloads_idle_model(self):
        response = MagicMock()
        response.__enter__.return_value.read.return_value = json.dumps(
            {"message": {"content": "{}"}, "eval_count": 1}
        ).encode()
        with patch("core.ollama_client.select_model", return_value="mock:1b"), \
             patch("core.ollama_client.urllib.request.urlopen", return_value=response) as urlopen:
            result = chat("prompt", num_ctx=2048, num_predict=100,
                          json_mode=True, think=False)
        payload = json.loads(urlopen.call_args.args[0].data)
        self.assertEqual(payload["options"]["num_ctx"], 2048)
        self.assertEqual(payload["options"]["num_predict"], 100)
        self.assertEqual(payload["keep_alive"], "1m")
        self.assertFalse(payload["think"])
        self.assertEqual(result["response"], "{}")

    def test_legacy_cli_models_command_remains_available(self):
        output = io.StringIO()
        with patch("pentest_ai.__main__.installed_models", return_value=["qwen3.5:4b"]), \
             patch("sys.stdout", output):
            status = cli_main(["models"])
        self.assertEqual(status, 0)
        payload = json.loads(output.getvalue())
        self.assertTrue(payload["ollama_available"])
        self.assertIn("general", payload["configured_models"]["roles"])

    def test_legacy_cli_ingest_command_remains_available(self):
        output = io.StringIO()
        artifact = {"sha256": "e" * 64}
        with patch("pentest_ai.__main__.ingest", return_value=(Path("evidence/test.json"), artifact)), \
             patch("sys.stdout", output):
            status = cli_main(["ingest", "source.json"])
        self.assertEqual(status, 0)
        self.assertIn("e" * 64, output.getvalue())

    def test_agent_cli_errors_are_structured(self):
        output = io.StringIO()
        with patch("pentest_ai.__main__.run_rag", side_effect=OllamaUnavailable("local service down")), \
             patch("sys.stdout", output):
            status = cli_main(["ask", "CWE-89", "--json"])
        self.assertEqual(status, 1)
        self.assertEqual(json.loads(output.getvalue()), {"error": "local service down"})


@unittest.skipUnless(os.environ.get("KRONOS_LIVE_OLLAMA") == "1", "set KRONOS_LIVE_OLLAMA=1 for genuine local inference")
class OllamaLiveIntegrationTest(unittest.TestCase):
    def test_local_json_inference(self):
        from core.ollama_client import chat
        result = chat("Return JSON only: {\"local_inference\": true}", role="general",
                      system="Return exactly the requested small JSON object.",
                      num_ctx=1024, num_predict=64, json_mode=True, think=False)
        parsed = json.loads(result["response"])
        self.assertTrue(parsed.get("local_inference"))
        self.assertTrue(result["model"])


if __name__ == "__main__":
    unittest.main()
