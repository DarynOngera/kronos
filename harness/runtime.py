"""KRONOS-owned session, model, tool, policy and evidence runtime."""
import json
import time
from datetime import datetime, timezone
from pathlib import Path

from harness.approvals import ApprovalManager
from harness.context import ContextManager
from harness.events import EventStore
from harness.executor import ExecutionLimiter
from harness.evidence import EvidenceStore
from harness.discovery import ToolDiscovery
from harness.model_router import ModelRouter
from harness.policy import PolicyEngine
from harness.policy import PolicyDenied
from harness.providers import OllamaProvider, ProviderRegistry
from harness.sessions import SessionStore
from harness.tool_registry import ToolRegistry, validate_schema
from harness.tools import register_default_tools


class HarnessRuntime:
    def __init__(self, root=None, *, scope_path=None, providers=None, tools=None):
        self.root = Path(root or Path(__file__).resolve().parents[1]).resolve()
        self.state_dir = self.root / "state"
        self.logs_dir = self.root / "logs"
        self.evidence_dir = self.root / "evidence" / "store"
        self.db_path = self.state_dir / "kronos.db"
        self.sessions = SessionStore(self.db_path)
        self.execution = ExecutionLimiter(self.db_path)
        self.events = EventStore(self.logs_dir / "harness-events.jsonl")
        self.approvals = ApprovalManager(self.db_path)
        self.evidence = EvidenceStore(self.evidence_dir)
        self.policy = PolicyEngine(scope_path, approval_manager=self.approvals)
        model_config = self.root / "config" / "models.json"
        if not model_config.is_file():
            model_config = Path(__file__).resolve().parents[1] / "config" / "models.json"
        self.models = ModelRouter(model_config)
        self.context = ContextManager()
        self.providers = providers or ProviderRegistry()
        if providers is None:
            self.providers.register(OllamaProvider())
        self.tools = tools or ToolRegistry()
        if tools is None:
            register_default_tools(self.tools)
        self.discovery = ToolDiscovery(self.tools, self.policy)

    def create_session(self, assessment_id, objective, *, target=None, role="general"):
        if not isinstance(assessment_id, str) or not assessment_id.strip():
            raise ValueError("assessment_id is required")
        if not isinstance(objective, str) or not objective.strip():
            raise ValueError("objective is required")
        session = self.sessions.create(assessment_id.strip(), objective.strip(),
                                       target=target, role=role)
        self.events.emit("session.created", assessment_id=assessment_id,
                         session_id=session["session_id"],
                         payload={"target": target, "role": role})
        return session

    def ask(self, session_id, text, *, role=None, include_tools=True, include_history=True,
            context_size=None):
        session = self.sessions.get(session_id)
        if session["status"] != "active":
            raise RuntimeError(f"Session is not active: {session['status']}")
        self.sessions.append_message(session_id, "user", text)
        route = self.models.route(role or session["role"])
        effective_context_size = int(context_size or route["context_size"])
        history = (self.sessions.messages(session_id) if include_history else
                   [{"role": "user", "content": text}])
        messages = [{"role": "system", "content":
                     f"Assessment: {session['assessment_id']}\nObjective: {session['objective']}\n"
                     f"Declared target: {session['target'] or 'none'}"},
                    *history]
        context = self.context.assemble(
            messages, context_size=effective_context_size,
            tool_schemas=self.tools.schemas() if include_tools else ())
        provider = self.providers.get(route["provider"])
        self.events.emit("model.requested", assessment_id=session["assessment_id"],
                         session_id=session_id, payload={"provider": route["provider"],
                         "model": route["model"], "role": route["role"]})
        try:
            result = provider.complete(context["messages"], role=route["role"], model=route["model"],
                                       options={"system": context["system"],
                                                "num_ctx": effective_context_size})
        except Exception as exc:
            self.events.emit("model.failed", assessment_id=session["assessment_id"],
                             session_id=session_id, payload={"error": str(exc)})
            raise
        self.sessions.append_message(session_id, "assistant", result["text"],
                                     {"provider": result["provider"], "model": result["model"],
                                      "metrics": result.get("metrics", {})})
        self.events.emit("model.completed", assessment_id=session["assessment_id"],
                         session_id=session_id, payload={"provider": result["provider"],
                         "model": result["model"], "metrics": result.get("metrics", {})})
        return {**result, "context": {"estimated_tokens": context["estimated_tokens"],
                                       "context_size": effective_context_size}}

    def create_task(self, session_id, *, max_steps=8, state=None):
        session = self.sessions.get(session_id)
        task = self.sessions.create_task(session_id, max_steps=max_steps, state=state)
        self.events.emit("task.created", assessment_id=session["assessment_id"],
                         session_id=session_id, task_id=task["task_id"],
                         payload={"max_steps": max_steps})
        return task

    def execute_tool(self, session_id, name, arguments, *, task_id=None):
        session = self.sessions.get(session_id)
        if session["status"] != "active":
            raise RuntimeError(f"Session is not active: {session['status']}")
        tool = self.tools.get(name)
        validate_schema(arguments, tool.schema)
        try:
            decision = self.policy.authorize(
                assessment_id=session["assessment_id"], target=session["target"],
                tool_name=name, arguments=arguments, impact=tool.impact,
                profile=tool.profile, scope_required=tool.scope_required)
        except Exception as exc:
            self.events.emit("policy.denied", assessment_id=session["assessment_id"],
                             session_id=session_id, task_id=task_id,
                             payload={"tool": name, "reason": str(exc)})
            raise

        self.events.emit("tool.started", assessment_id=session["assessment_id"],
                         session_id=session_id, task_id=task_id,
                         payload={"tool": name, "target": session["target"],
                                  "impact": tool.impact, "profile": tool.profile})
        if decision.get("approval_required"):
            self.events.emit("approval.consumed", assessment_id=session["assessment_id"],
                             session_id=session_id, task_id=task_id,
                             payload={"tool": name, "target": session["target"]})
        started = time.monotonic()
        started_at = datetime.now(timezone.utc).isoformat()
        try:
            with self.execution.acquire(session["target"] or "local",
                                        rate_limit_per_minute=decision.get("rate_limit_per_minute", 12),
                                        max_concurrent=decision.get("max_concurrent", 1)):
                output = tool.adapter(session, arguments, timeout_seconds=tool.timeout_seconds)
            if tool.output_schema is not None:
                validate_schema(output, tool.output_schema, path="tool output")
            evidence = self.evidence.save(output, assessment_id=session["assessment_id"],
                                          session_id=session_id, kind=name, source_tool=name)
            result = {"tool": name, "status": "completed", "target": session["target"],
                      "started_at": started_at,
                      "completed_at": datetime.now(timezone.utc).isoformat(),
                      "duration_ms": round((time.monotonic() - started) * 1000, 2),
                      "result": output, "evidence": evidence, "policy": decision}
            self.sessions.append_message(session_id, "tool", json.dumps(result, ensure_ascii=False),
                                         {"tool": name, "evidence": evidence})
            if task_id:
                self.sessions.advance_task(task_id, state={"last_tool": name, "evidence": evidence})
            self.events.emit("tool.completed", assessment_id=session["assessment_id"],
                             session_id=session_id, task_id=task_id,
                             payload={"tool": name, "evidence": evidence})
            return result
        except Exception as exc:
            self.events.emit("tool.failed", assessment_id=session["assessment_id"],
                             session_id=session_id, task_id=task_id,
                             payload={"tool": name, "error": str(exc)})
            raise

    def available_tools(self, session_id, target_url, *, profile="web_baseline"):
        session = self.sessions.get(session_id)
        if session["status"] != "active":
            raise RuntimeError(f"Session is not active: {session['status']}")
        plan = self.discovery.discover(session, target_url, profile=profile)
        return [{**item, "name": item["tool"],
                 "description": self.tools.get(item["tool"]).description} for item in plan]

    def execute_profile(self, session_id, target_url, *, profile="web_baseline", task_id=None):
        session = self.sessions.get(session_id)
        plan = self.discovery.discover(session, target_url, profile=profile)
        denied = [item for item in plan if item["status"] != "ready"]
        if denied:
            reason = "; ".join(f"{item['tool']}: {item['reason']}" for item in denied)
            self.events.emit("policy.denied", assessment_id=session["assessment_id"],
                             session_id=session_id, task_id=task_id,
                             payload={"profile": profile, "reason": reason})
            raise PolicyDenied(f"Profile preflight denied: {reason}")
        results = []
        for item in plan:
            tool = self.tools.get(item["tool"])
            try:
                results.append(self.execute_tool(session_id, tool.name,
                                                 {"url": target_url}, task_id=task_id))
            except PolicyDenied:
                raise
            except Exception as exc:
                results.append({"tool": tool.name, "status": "failed", "error": str(exc)})
        return {"profile": profile, "target_url": target_url,
                "selected_tools": [item["tool"] for item in plan], "results": results}

    def cancel_session(self, session_id):
        session = self.sessions.get(session_id)
        self.sessions.set_status(session_id, "cancelled")
        self.events.emit("session.cancelled", assessment_id=session["assessment_id"],
                         session_id=session_id)

    def approve_action(self, assessment_id, tool_name, target, arguments, *, approved_by):
        self.policy.validate_session(assessment_id, target)
        approval_id = self.approvals.approve(assessment_id, tool_name, target,
                                             arguments, approved_by=approved_by)
        self.events.emit("approval.granted", assessment_id=assessment_id,
                         actor=approved_by, payload={"approval_id": approval_id,
                         "tool": tool_name, "target": target})
        return approval_id
