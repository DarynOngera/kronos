"""Capability-aware model role routing."""

import json
from pathlib import Path


class ModelRouter:
    def __init__(self, config_path=None):
        path = Path(config_path or Path(__file__).resolve().parents[1] / "config/models.json")
        self.config = json.loads(path.read_text(encoding="utf-8"))

    def route(self, role="general", *, requires=()):
        model = self.config.get("roles", {}).get(role, self.config["default"])
        capabilities = self.config.get("model_capabilities", {}).get(model, {})
        def verified(capability):
            value = capabilities.get(capability, False)
            return bool(value.get("verified")) if isinstance(value, dict) else bool(value)

        missing = [capability for capability in requires if not verified(capability)]
        if missing:
            raise ValueError(f"Configured model {model} lacks required capabilities: {', '.join(missing)}")
        return {"provider": self.config.get("model_providers", {}).get(model, "ollama"),
                "model": model, "role": role,
                "context_size": self.config.get("context_sizes", {}).get(role, 2048),
                "capabilities": capabilities}
