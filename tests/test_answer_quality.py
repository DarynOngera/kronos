import json
import re
import unittest

from benchmarks.answer_quality.evaluate import evidence_fixture, read_cases, score_run
from core.retrieval import RetrievalTrace
from workflows.rag import assemble_context


class AnswerQualityTests(unittest.TestCase):
    def test_case_labels_are_present_and_evidence_fixture_is_deterministic(self):
        case = read_cases()[0]
        self.assertEqual(case["case_id"], "sql_injection_guidance_and_scope")
        self.assertEqual(evidence_fixture(case), evidence_fixture(case))
        self.assertEqual(len(evidence_fixture(case)["sha256"]), 64)

    def test_quality_metrics_separate_context_coverage_from_citation_structure(self):
        case = {"expected_archive_doc_ids": ["CWE-89", "owasp-doc"],
                "expected_wiki_paths": ["weaknesses/CWE-89.md", "concepts/owasp.md"]}
        result = {"context_trace": {"included_sources": [
            {"kind": "archive", "citation_id": "CWE-89"},
            {"kind": "wiki_source", "source_file": "weaknesses/CWE-89.md"},
        ]}, "response": {"claims": [{"supporting_evidence": ["CWE-89"]}],
                      "uncertainties": ["No target evidence supplied."],
                      "citation_validation": {"issues": []}}}
        scores = score_run(case, result)
        self.assertEqual(scores["context_evidence_completeness"], 0.5)
        self.assertEqual(scores["citation_support_rate_structural"], 1.0)
        self.assertTrue(scores["uncertainty_handling_proxy"])
        self.assertIsNone(scores["manual_review"]["factual_correctness_0_to_2"])

    def test_retrieval_modes_include_archived_context_only_when_enabled(self):
        from benchmarks.answer_quality.evaluate import run_mode
        case = read_cases()[0]
        def responder(prompt, **kwargs):
            citations = re.findall(r"CITATION_ID: ([^\s]+)", prompt)
            citation = citations[0] if citations else ""
            response = {"summary": "", "claims": [{"classification": "Inferred",
                "claim": "The provided records describe security guidance.",
                "supporting_evidence": [citation], "confidence": "medium",
                "confidence_explanation": "Cited context", "impact_assessment": "unknown",
                "remediation": "Review source guidance", "cvss": None}], "uncertainties": ["Target evidence absent."]}
            return {"response": json.dumps(response), "model": "mock", "metrics": {"elapsed_seconds": 0.01}}
        raw = run_mode(case, "raw-source", model_chat=responder)
        wiki = run_mode(case, "wiki-only", model_chat=responder)
        self.assertTrue(any(item["kind"] == "archive" for item in raw["context_trace"]["included_sources"]))
        self.assertFalse(any(item["kind"] == "archive" for item in wiki["context_trace"]["included_sources"]))

    def test_large_wiki_page_is_truncated_instead_of_dropped(self):
        trace = RetrievalTrace("SQL parameterization", "SQL parameterization", [], False,
                               None, None, False, [])
        page = {"citation_id": "wiki:concepts/sql.md#123", "path": "concepts/sql.md",
                "title": "SQL Injection", "sha256": "a" * 64,
                "text": ("SQL injection prevention uses parameterized statements.\n" * 100),
                "page_type": "source_record"}
        _context, info = assemble_context("SQL parameterization", trace, wiki_pages=[page],
                                          role="security", max_context_tokens=220)
        self.assertEqual(info["included_sources"][0]["citation_id"], page["citation_id"])
        self.assertTrue(info["included_sources"][0]["truncated"])
        self.assertLessEqual(info["estimated_tokens"], 220)


if __name__ == "__main__":
    unittest.main()
