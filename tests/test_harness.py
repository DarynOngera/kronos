import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from harness.approvals import ApprovalManager
from harness.context import ContextManager
from harness.events import EventStore
from harness.executor import ExecutionLimitError, ExecutionLimiter
from harness.policy import PolicyDenied, PolicyEngine
from harness.providers import ProviderRegistry
from harness.runtime import HarnessRuntime
from harness.model_router import ModelRouter
from harness.sessions import SessionStore
from harness.tool_registry import Tool, ToolRegistry, validate_schema
from workflows.assessment import run_passive_assessment


class _Provider:
    provider_id = "ollama"

    def complete(self, messages, *, role, model, options):
        return {"provider": self.provider_id, "model": model,
                "text": "answer", "metrics": {"prompt_eval_count": len(messages)}}


class HarnessTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def write_scope(self, *, port=None, authorization="AUTHORIZED", assessment_id="lab-1",
                    active_testing_enabled=False):
        config = {"assessment_id": assessment_id, "authorization": authorization,
                  "targets": ["localhost", "127.0.0.1", "::1"],
                  "excluded_targets": [], "allowed_domains": ["localhost"],
                  "allowed_networks": ["127.0.0.0/8", "::1/128"],
                  "allowed_protocols": ["http", "https"],
                  "allowed_ports": [port or 80, 443],
                  "active_testing_enabled": active_testing_enabled}
        path = self.root / "scope.json"
        path.write_text(json.dumps(config))
        return path

    def test_session_messages_tasks_and_events_persist(self):
        db = self.root / "state.db"
        sessions = SessionStore(db)
        session = sessions.create("lab-1", "inspect local service", target="localhost")
        sessions.append_message(session["session_id"], "user", "Check headers")
        task = sessions.create_task(session["session_id"], max_steps=1)
        sessions.advance_task(task["task_id"], status="completed")
        recovered = SessionStore(db)
        self.assertEqual(recovered.messages(session["session_id"])[0]["content"], "Check headers")
        self.assertEqual(recovered.get_task(task["task_id"])["status"], "completed")
        events = EventStore(self.root / "events.jsonl")
        events.emit("session.created", assessment_id="lab-1", session_id=session["session_id"])
        self.assertEqual(events.read(session_id=session["session_id"])[0]["type"], "session.created")

    def test_tool_schema_rejects_unknown_or_wrong_arguments(self):
        schema = {"type": "object", "properties": {"query": {"type": "string"}},
                  "required": ["query"], "additionalProperties": False}
        with self.assertRaisesRegex(ValueError, "Unknown arguments"):
            validate_schema({"query": "x", "shell": "id"}, schema)
        with self.assertRaisesRegex(ValueError, "Expected string"):
            validate_schema({"query": 3}, schema)
        registry = ToolRegistry()
        registry.register(Tool("x", "x", schema, lambda *_a, **_k: None, scope_required=False))
        with self.assertRaisesRegex(ValueError, "already registered"):
            registry.register(Tool("x", "x", schema, lambda *_a, **_k: None))

    def test_context_manager_bounds_history_and_preserves_latest_request(self):
        context = ContextManager(output_reserve=20, system_prompt="system").assemble(
            [{"role": "user", "content": "old " * 100},
             {"role": "user", "content": "CURRENT REQUEST"}], context_size=50)
        self.assertEqual(context["messages"][-1]["content"], "CURRENT REQUEST")
        self.assertLessEqual(context["estimated_tokens"] + context["output_reserve"], 50)
        truncated = ContextManager(output_reserve=20, system_prompt="s").assemble(
            [{"role": "user", "content": "x" * 10000}], context_size=100)
        self.assertLessEqual(truncated["estimated_tokens"] + truncated["output_reserve"], 100)

    def test_model_router_does_not_claim_unverified_tool_capabilities(self):
        router = ModelRouter()
        with self.assertRaisesRegex(ValueError, "tool_calling"):
            router.route("general", requires=("tool_calling",))
        with self.assertRaisesRegex(ValueError, "structured_output"):
            router.route("general", requires=("structured_output",))

    def test_provider_registry_and_runtime_model_call(self):
        providers = ProviderRegistry()
        providers.register(_Provider())
        runtime = HarnessRuntime(root=self.root, scope_path=self.write_scope(), providers=providers)
        session = runtime.create_session("lab-1", "answer a question", role="general")
        result = runtime.ask(session["session_id"], "What is CWE-89?")
        self.assertEqual(result["text"], "answer")
        self.assertEqual(runtime.sessions.messages(session["session_id"])[-1]["role"], "assistant")

    def test_tool_profile_selects_checks_from_target_scheme(self):
        runtime = HarnessRuntime(root=self.root, scope_path=self.write_scope(port=8080))
        session = runtime.create_session("lab-1", "inspect web target", target="localhost")
        http_tools = {item["name"] for item in runtime.available_tools(
            session["session_id"], "http://localhost:8080/")}
        https_tools = {item["name"] for item in runtime.available_tools(
            session["session_id"], "https://localhost:8443/")}
        active = runtime.available_tools(session["session_id"], "http://localhost:8080/",
                                         profile="web_active_safe")
        self.assertEqual(http_tools, {"inspect_http_headers", "inspect_cors"})
        self.assertEqual(https_tools, {"inspect_http_headers", "inspect_cors", "inspect_tls"})
        self.assertEqual({item["name"] for item in active},
                         {"inspect_http_headers", "inspect_cors", "test_reflected_marker"})
        self.assertEqual({item["name"] for item in active if item["status"] == "denied"},
                         {"test_reflected_marker"})

    def test_policy_rejects_unconfigured_or_wrong_assessment(self):
        path = self.write_scope(authorization="UNCONFIGURED")
        policy = PolicyEngine(path)
        with self.assertRaises(PolicyDenied):
            policy.authorize(assessment_id="lab-1", target="localhost", tool_name="inspect",
                             arguments={"url": "http://localhost"})
        path = self.write_scope()
        with self.assertRaisesRegex(PolicyDenied, "assessment ID"):
            PolicyEngine(path).authorize(assessment_id="wrong", target="localhost",
                                         tool_name="inspect", arguments={})

    def test_intrusive_policy_is_denied_while_active_testing_is_disabled(self):
        path = self.write_scope()
        with self.assertRaisesRegex(PolicyDenied, "Active testing is disabled"):
            PolicyEngine(path).authorize(assessment_id="lab-1", target="localhost",
                                         tool_name="intrusive", arguments={},
                                         impact="intrusive", profile="active")

    def test_intrusive_approval_is_bound_to_request_and_consumed_once(self):
        path = self.write_scope()
        config = json.loads(path.read_text())
        config["active_testing_enabled"] = True
        path.write_text(json.dumps(config))
        approvals = ApprovalManager(self.root / "approval.db")
        policy = PolicyEngine(path, approval_manager=approvals)
        arguments = {"profile": "lab-safe"}
        with self.assertRaisesRegex(PolicyDenied, "one-time operator approval"):
            policy.authorize(assessment_id="lab-1", target="localhost", tool_name="test",
                             arguments=arguments, impact="intrusive", profile="active")
        approvals.approve("lab-1", "test", "localhost", arguments, approved_by="operator")
        self.assertTrue(policy.authorize(assessment_id="lab-1", target="localhost",
                                         tool_name="test", arguments=arguments,
                                         impact="intrusive", profile="active")["allowed"])
        with self.assertRaisesRegex(PolicyDenied, "one-time operator approval"):
            policy.authorize(assessment_id="lab-1", target="localhost", tool_name="test",
                             arguments=arguments, impact="intrusive", profile="active")

    def test_execution_rate_limit_persists_for_target(self):
        limiter = ExecutionLimiter(self.root / "execution.db")
        with limiter.acquire("localhost", rate_limit_per_minute=1):
            pass
        with self.assertRaises(ExecutionLimitError):
            with limiter.acquire("localhost", rate_limit_per_minute=1):
                pass

    def test_execution_concurrency_lease_is_enforced(self):
        limiter = ExecutionLimiter(self.root / "concurrency.db")
        with limiter.acquire("localhost", max_concurrent=1):
            with self.assertRaisesRegex(ExecutionLimitError, "concurrency limit"):
                with limiter.acquire("127.0.0.1", max_concurrent=1):
                    pass

    def test_dns_resolution_is_checked_against_excluded_networks(self):
        path = self.write_scope(port=8080)
        config = json.loads(path.read_text())
        config["excluded_targets"] = ["192.0.2.0/24"]
        path.write_text(json.dumps(config))
        policy = PolicyEngine(path, resolver=lambda _host, _port: ["192.0.2.7"])
        with self.assertRaisesRegex(PolicyDenied, "Resolved address is excluded"):
            policy.authorize(assessment_id="lab-1", target="localhost", tool_name="inspect",
                             arguments={"url": "http://localhost:8080/"})

    def test_passive_local_lab_workflow_persists_evidence_and_reports(self):
        class Response:
            status = 200
            headers = {"X-Lab": "local-only"}
            def close(self):
                pass

        class Opener:
            def __init__(self):
                self.methods = []
            def open(self, request, timeout):
                self.methods.append(request.get_method())
                self.timeout = timeout
                return Response()

        opener = Opener()
        with patch("harness.tools.build_opener", return_value=opener):
            scope = self.write_scope(port=8080)
            result = run_passive_assessment(
                assessment_id="lab-1", target="localhost",
                url="http://localhost:8080/", objective="Inspect local headers",
                scope_path=scope, root=self.root)
        self.assertEqual(result["report"]["assets"][0]["url"], "http://localhost:8080/")
        self.assertEqual(opener.methods, ["HEAD", "OPTIONS"])
        self.assertGreater(len(result["report"]["findings"]), 0)
        self.assertTrue(all(item["classification"] == "Inferred"
                            for item in result["report"]["findings"]))
        self.assertEqual(len(result["report"]["evidence"]), 2)
        self.assertTrue(all(Path(item["path"]).is_file() for item in result["report"]["evidence"]))
        self.assertTrue(Path(result["json_report"]).is_file())
        self.assertTrue(Path(result["markdown_report"]).is_file())
        self.assertEqual(opener.timeout, 5)

    def test_active_profile_requires_scope_flag_and_reports_reflection_as_inferred(self):
        class Response:
            status = 200
            headers = {}
            def __init__(self, request):
                self.body = request.full_url.split("kronos_reflection_probe=")[-1].encode()
            def read(self, size):
                return self.body[:size]
            def close(self):
                pass

        class Opener:
            def __init__(self):
                self.methods = []
            def open(self, request, timeout):
                self.methods.append(request.get_method())
                return Response(request)

        opener = Opener()
        scope = self.write_scope(port=8080)
        with patch("harness.tools.build_opener", return_value=opener):
            with self.assertRaisesRegex(PolicyDenied, "Profile preflight denied"):
                run_passive_assessment(assessment_id="lab-1", target="localhost",
                                       url="http://localhost:8080/", objective="test reflection",
                                       scope_path=scope, root=self.root, profile="web_active_safe")
        self.assertEqual(opener.methods, [])

        scope = self.write_scope(port=8080, active_testing_enabled=True)
        with patch("harness.tools.build_opener", return_value=opener):
            result = run_passive_assessment(assessment_id="lab-1", target="localhost",
                                            url="http://localhost:8080/", objective="test reflection",
                                            scope_path=scope, root=self.root, profile="web_active_safe")
        self.assertEqual(opener.methods, ["HEAD", "OPTIONS", "GET"])
        reflected = [item for item in result["report"]["findings"]
                     if item["title"] == "Review reflected input handling"]
        self.assertEqual(len(reflected), 1)
        self.assertEqual(reflected[0]["classification"], "Inferred")
        self.assertIn("does not establish XSS", reflected[0]["claim"])


if __name__ == "__main__":
    unittest.main()
