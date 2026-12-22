"""Bounded passive assessment workflow for an authorized lab target."""

import json
import re
from pathlib import Path

from harness.runtime import HarnessRuntime


def build_passive_report(result, *, assessment_id, target, objective):
    observed = result["result"]
    return {
        "schema_version": 1,
        "assessment": {"assessment_id": assessment_id, "target": target, "objective": objective},
        "authorization": result["policy"],
        "methodology": [{"tool": "inspect_http_headers", "method": "HTTP HEAD",
                         "impact": "low", "redirects_followed": 0}],
        "assets": [{"target": target, "url": observed["url"], "status": observed["status"]}],
        "findings": [],
        "observations": [{"classification": "Observed", "claim":
                           f"The endpoint returned HTTP status {observed['status']} and {len(observed['headers'])} response headers.",
                           "evidence": result["evidence"]}],
        "evidence": [result["evidence"]],
        "limitations": ["One HTTP HEAD request was made; response bodies and application behavior were not tested.",
                        "No active vulnerability tests were run; an empty findings list is not a security assurance."],
        "tool_manifest": [{"name": "inspect_http_headers", "version": "KRONOS native adapter"}],
        "model_manifest": [],
    }


def render_markdown(report):
    assessment = report["assessment"]
    lines = ["# KRONOS Passive Assessment Report", "", "## Executive summary", "",
             f"A bounded passive header inspection was completed for `{assessment['target']}`.",
             "No active vulnerability tests were run.", "", "## Assessment identity", "",
             f"- Assessment: `{assessment['assessment_id']}`", f"- Target: `{assessment['target']}`",
             f"- Objective: {assessment['objective']}", "", "## Authorization and scope", "",
             f"- Policy result: {report['authorization']['reason']}", "", "## Methodology", "",
             "- One HTTP HEAD request; redirects disabled; five-second adapter timeout.", "",
             "## Assets assessed", "", f"- `{report['assets'][0]['url']}` returned HTTP {report['assets'][0]['status']}.",
             "", "## Findings", "", "No confirmed vulnerabilities were produced by this passive workflow.",
             "", "## Observations", "", f"- **Observed:** {report['observations'][0]['claim']}",
             f"  Evidence: `{report['evidence'][0]['path']}` (SHA-256 `{report['evidence'][0]['sha256']}`).",
             "", "## Limitations", ""]
    lines.extend(f"- {item}" for item in report["limitations"])
    lines.extend(["", "## Tool and model manifest", "", "- Tool: `inspect_http_headers` (KRONOS native adapter).",
                  "- No model was used to create this report.", ""])
    return "\n".join(lines)


def run_passive_assessment(*, assessment_id, target, url, objective,
                           scope_path=None, root=None, role="general"):
    runtime = HarnessRuntime(root=root, scope_path=scope_path)
    session = runtime.create_session(assessment_id, objective, target=target, role=role)
    task = runtime.create_task(session["session_id"], max_steps=2,
                               state={"workflow": "passive-http-headers", "url": url})
    result = runtime.execute_tool(session["session_id"], "inspect_http_headers", {"url": url},
                                  task_id=task["task_id"])
    runtime.sessions.advance_task(task["task_id"], status="completed",
                                  state={"evidence": result["evidence"]})
    report = build_passive_report(result, assessment_id=assessment_id,
                                  target=target, objective=objective)
    safe_id = re.sub(r"[^A-Za-z0-9_.-]+", "_", assessment_id)[:64] or "assessment"
    reports = runtime.root / "reports"
    reports.mkdir(parents=True, exist_ok=True)
    json_path = reports / f"{safe_id}-{session['session_id'][:8]}.json"
    markdown_path = json_path.with_suffix(".md")
    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    markdown_path.write_text(render_markdown(report), encoding="utf-8")
    runtime.events.emit("assessment.reported", assessment_id=assessment_id,
                        session_id=session["session_id"], task_id=task["task_id"],
                        payload={"json_report": str(json_path), "markdown_report": str(markdown_path)})
    return {"session": session, "task_id": task["task_id"], "report": report,
            "json_report": str(json_path), "markdown_report": str(markdown_path)}
