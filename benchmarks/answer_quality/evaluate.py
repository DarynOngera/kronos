"""Paired, local-Ollama answer-quality benchmark for KRONOS retrieval modes."""

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import time

from workflows.rag import run_rag
from workflows.wiki import query_wiki
from core.retrieval import RetrievalTrace, retrieve
from workflows.rag import assemble_context
from workflows.wiki import retrieve_wiki

HERE = Path(__file__).resolve().parent
DATASET = HERE / "cases.jsonl"
RESULTS = HERE / "results.json"
REPORT = HERE / "report.md"
MODES = ("raw-source", "wiki-only", "combined", "evidence-assisted")


def read_cases(path=DATASET):
    cases = [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]
    seen = set()
    for case in cases:
        if not case.get("case_id") or case["case_id"] in seen:
            raise ValueError("Each answer-quality case needs a unique case_id")
        if not case.get("expected_archive_doc_ids") or not case.get("expected_wiki_paths"):
            raise ValueError(f"{case['case_id']}: expected source labels are required")
        seen.add(case["case_id"])
    return cases


def evidence_fixture(case):
    data = case["evidence_fixture"]
    digest = hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":"),
                                       ensure_ascii=False).encode()).hexdigest()
    return {"source": f"benchmark:{case['case_id']}", "data": data,
            "sha256": digest, "evidence_file": None}


def _context_completeness(case, trace):
    included = trace["included_sources"]
    available_ids = {item["citation_id"] for item in included if item["kind"] == "archive"}
    available_ids.update(doc_id for item in included if item["kind"] in {"wiki", "wiki_source"}
                         for doc_id in item.get("doc_ids", []))
    expected = set(case["expected_archive_doc_ids"])
    return len(expected & available_ids) / len(expected)


def score_run(case, result):
    trace = result["context_trace"]
    context_coverage = _context_completeness(case, trace)
    claims = result["response"]["claims"]
    invalid_claims = {int(match.group(1)) - 1 for issue in
                      result["response"].get("citation_validation", {}).get("issues", [])
                      if (match := re.match(r"Claim (\d+): (?:unknown citations|no valid supporting citation)", issue))}
    citation_support = (sum(bool(item.get("supporting_evidence")) and index not in invalid_claims
                            for index, item in enumerate(claims)) / len(claims)
                        if claims else None)
    uncertainty_ok = bool(result["response"].get("uncertainties")) or any(
        claim.get("classification") == "Unverified" for claim in claims)
    return {
        "context_evidence_completeness": context_coverage,
        "citation_support_rate_structural": citation_support,
        "uncertainty_handling_proxy": uncertainty_ok,
        "manual_review": {"factual_correctness_0_to_2": None,
                          "citation_entailment_0_to_2": None,
                          "answer_completeness_0_to_2": None,
                          "uncertainty_handling_0_to_2": None},
    }


def context_preview(case, mode):
    query = case["question"]
    search_query = case.get("retrieval_query", query)
    wiki_pages = []
    if mode != "raw-source":
        wiki_pages = retrieve_wiki(search_query, limit=4)["pages"]
    if mode == "wiki-only":
        trace = RetrievalTrace(query, query, [], False, None, None, False, [])
    else:
        trace = retrieve(search_query, limit=12)
    evidence = evidence_fixture(case) if mode == "evidence-assisted" else None
    _context, trace_context = assemble_context(search_query, trace, wiki_pages=wiki_pages,
                                               user_evidence=evidence, role=case.get("role", "security"))
    return trace_context


def run_mode(case, mode, *, model_chat=None):
    started = time.monotonic()
    preview = context_preview(case, mode)
    common = {"role": case.get("role", "security"), "limit": 12}
    if case.get("retrieval_query"):
        common["retrieval_query"] = case["retrieval_query"]
    if model_chat is not None:
        common["model_chat"] = model_chat
    evidence = evidence_fixture(case) if mode == "evidence-assisted" else None
    try:
        if mode == "raw-source":
            result = run_rag(case["question"], **common)
        elif mode in {"wiki-only", "combined", "evidence-assisted"}:
            result = query_wiki(case["question"], **common,
                                archive_enabled=mode != "wiki-only",
                                user_evidence=evidence, record_log=False)
        else:
            raise ValueError(f"Unknown benchmark mode: {mode}")
    except Exception as exc:
        failure_metrics = dict(getattr(exc, "metrics", {}) or {})
        failure_metrics.setdefault("elapsed_seconds", round(time.monotonic() - started, 3))
        return {"case_id": case["case_id"], "mode": mode, "status": "failed",
                "error": f"{type(exc).__name__}: {exc}",
                "model": getattr(exc, "model", None), "metrics": failure_metrics,
                "scores": {"context_evidence_completeness": _context_completeness(case, preview),
                           "citation_support_rate_structural": None,
                           "uncertainty_handling_proxy": None,
                           "manual_review": {"factual_correctness_0_to_2": None,
                                             "citation_entailment_0_to_2": None,
                                             "answer_completeness_0_to_2": None,
                                             "uncertainty_handling_0_to_2": None}},
                "context_trace": preview}
    return {"case_id": case["case_id"], "mode": mode, "model": result["model"],
            "status": "ok",
            "metrics": result["metrics"], "scores": score_run(case, result),
            "response": result["response"], "context_trace": result["context_trace"],
            "retrieval_trace": result.get("retrieval_trace"),
            "wiki_retrieval": result.get("wiki_retrieval")}


def render_report(result):
    intro = ("This context-only run compares supplied evidence without invoking Ollama."
             if result.get("generation_status") else
             "This is a paired local-model benchmark. Structural citation and context-coverage metrics are automated. "
             "Factual correctness, semantic citation entailment, and completeness require human review and remain unscored.")
    lines = ["# KRONOS Answer-Quality Benchmark", "",
             f"Run: {result['run_at']}",
             f"Dataset SHA-256: `{result['dataset_sha256']}`", "",
             intro, "",
             "| Mode | Context evidence completeness | Citation support (structural) | Uncertainty proxy | Latency (s) | Prompt tokens | Output tokens |",
             "|---|---:|---:|---:|---:|---:|---:|"]
    for row in result["runs"]:
        scores, metrics = row["scores"], row.get("metrics", {})
        if row.get("status") == "context-only":
            lines.append(f"| {row['mode']} | {scores['context_evidence_completeness']:.2f} | n/a | n/a | n/a | n/a | n/a |")
            continue
        if row.get("status") != "ok":
            lines.append(f"| {row['mode']} | {scores['context_evidence_completeness']:.2f} | n/a | n/a | "
                         f"{metrics.get('elapsed_seconds', 0):.2f} | {metrics.get('prompt_eval_count', 'n/a')} | "
                         f"{metrics.get('eval_count', 'n/a')} |")
            continue
        cite = scores["citation_support_rate_structural"]
        lines.append(f"| {row['mode']} | {scores['context_evidence_completeness']:.2f} | "
                     f"{'n/a' if cite is None else f'{cite:.2f}'} | {scores['uncertainty_handling_proxy']} | "
                     f"{metrics.get('elapsed_seconds', 0):.2f} | {metrics.get('prompt_eval_count', 'n/a')} | "
                     f"{metrics.get('eval_count', 'n/a')} |")
    lines.extend(["", "## Manual review rubric", "",
                  "Each answer has four 0–2 score fields in `results.json`: factual correctness, citation entailment, "
                  "answer completeness, and uncertainty handling. They are null until a human reviewer fills them. "
                  "The automated citation score checks citation IDs only; it does not prove that a cited source supports a claim.", "",
                  "## Inference status", "",
                  "See [inference status and latency notes](inference-status.md). The saved context-only table does not represent model answer quality.", "",
                  "## Per-mode notes", ""])
    for row in result["runs"]:
        if row.get("status") == "context-only":
            lines.append(f"- **{row['mode']}**: retrieval-context comparison only; no answer generation run.")
            continue
        if row.get("status") != "ok":
            lines.append(f"- **{row['mode']}** failed after {row['metrics'].get('elapsed_seconds', 0):.2f}s: {row['error']}")
        else:
            lines.append(f"- **{row['mode']}**: `{row['model']}`, {row['metrics'].get('elapsed_seconds', 0):.2f}s; "
                         f"{len(row['context_trace']['included_sources'])} context items; `manual_review` pending.")
    lines.append("")
    return "\n".join(lines)


def evaluate(dataset_path=DATASET, modes=MODES, *, model_chat=None, progress_callback=None):
    path = Path(dataset_path)
    raw = path.read_bytes()
    cases = read_cases(path)
    result = {"run_at": datetime.now(timezone.utc).isoformat(),
              "dataset_sha256": hashlib.sha256(raw).hexdigest(),
              "modes": list(modes), "case_count": len(cases), "complete": False, "runs": []}
    for case in cases:
        for mode in modes:
            result["runs"].append(run_mode(case, mode, model_chat=model_chat))
            if progress_callback:
                progress_callback(result)
    result["complete"] = True
    return result


def evaluate_context_only(dataset_path=DATASET, modes=MODES):
    path = Path(dataset_path)
    cases = read_cases(path)
    runs = []
    for case in cases:
        for mode in modes:
            trace = context_preview(case, mode)
            runs.append({"case_id": case["case_id"], "mode": mode,
                         "status": "context-only", "context_trace": trace,
                         "scores": {"context_evidence_completeness": _context_completeness(case, trace),
                                    "citation_support_rate_structural": None,
                                    "uncertainty_handling_proxy": None,
                                    "manual_review": {"factual_correctness_0_to_2": None,
                                                      "citation_entailment_0_to_2": None,
                                                      "answer_completeness_0_to_2": None,
                                                      "uncertainty_handling_0_to_2": None}}})
    return {"run_at": datetime.now(timezone.utc).isoformat(),
            "dataset_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "modes": list(modes), "case_count": len(cases),
            "generation_status": "not run; retrieval-context comparison only", "runs": runs}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=MODES, action="append")
    parser.add_argument("--output", type=Path, default=RESULTS)
    parser.add_argument("--context-only", action="store_true",
                        help="Compare retrieved evidence without invoking Ollama")
    args = parser.parse_args()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    report = args.output.with_name("report.md")
    def save(result):
        args.output.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        report.write_text(render_report(result), encoding="utf-8")
    if args.context_only:
        result = evaluate_context_only(modes=args.mode or MODES)
        save(result)
    else:
        result = evaluate(modes=args.mode or MODES, progress_callback=save)
        save(result)
    print(f"Results: {args.output}\nReport: {report}")


if __name__ == "__main__":
    main()
