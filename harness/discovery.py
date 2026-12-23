"""Target-aware discovery and policy preflight for registered local tools."""

from harness.tool_registry import validate_schema


class ToolDiscovery:
    def __init__(self, registry, policy):
        self.registry = registry
        self.policy = policy

    def discover(self, session, target_url, *, profile="web_baseline"):
        candidates = self.registry.select_for_target(profile, target_url)
        plan = []
        for tool in candidates:
            arguments = {"url": target_url}
            validate_schema(arguments, tool.schema)
            try:
                decision = self.policy.authorize(
                    assessment_id=session["assessment_id"], target=session["target"],
                    tool_name=tool.name, arguments=arguments, impact=tool.impact,
                    profile=tool.profile, scope_required=tool.scope_required,
                    consume_approval=False)
                plan.append({"tool": tool.name, "status": "ready", "impact": tool.impact,
                             "profile": tool.profile, "policy": decision})
            except Exception as exc:
                plan.append({"tool": tool.name, "status": "denied", "impact": tool.impact,
                             "profile": tool.profile, "reason": str(exc)})
        return plan
