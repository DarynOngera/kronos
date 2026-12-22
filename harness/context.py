"""Bounded prompt/context assembly for KRONOS sessions."""

import json


def estimate_tokens(text):
    return (len(text.encode("utf-8")) + 3) // 4


class ContextManager:
    def __init__(self, *, output_reserve=512, system_prompt="You are KRONOS, an evidence-grounded security assistant."):
        self.output_reserve = output_reserve
        self.system_prompt = system_prompt

    def assemble(self, messages, *, context_size, tool_schemas=()):
        tools_text = json.dumps(list(tool_schemas), ensure_ascii=False, separators=(",", ":"))
        overhead = estimate_tokens(self.system_prompt + tools_text)
        available = max(0, context_size - self.output_reserve - overhead)
        if available < 4:
            raise ValueError("Context window is too small for the system prompt and output reserve")
        selected, used = [], 0
        for message in reversed(messages):
            cost = estimate_tokens(message["content"]) + 4
            if used + cost > available and selected:
                break
            if used + cost > available:
                content = message["content"][:max(0, (available - 4) * 4)]
                message = {**message, "content": content}
                cost = estimate_tokens(content) + 4
            selected.append(message)
            used += cost
        return {"system": self.system_prompt, "messages": list(reversed(selected)),
                "tools": list(tool_schemas), "context_size": context_size,
                "estimated_tokens": overhead + used, "output_reserve": self.output_reserve}
