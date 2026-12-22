"""Provider adapters and registry."""

from core.ollama_client import chat


class ProviderError(RuntimeError):
    pass


class OllamaProvider:
    provider_id = "ollama"

    def complete(self, messages, *, role="general", model=None, options=None):
        options = options or {}
        prompt = "\n\n".join(f"{item['role'].upper()}: {item['content']}" for item in messages)
        result = chat(prompt, role=role, system=options.get("system"),
                      num_ctx=options.get("num_ctx"), num_predict=options.get("num_predict"),
                      json_mode=options.get("json_mode", False))
        return {"provider": self.provider_id, "model": result["model"],
                "text": result["response"], "metrics": result.get("metrics", {})}


class ProviderRegistry:
    def __init__(self):
        self._providers = {}

    def register(self, provider):
        provider_id = getattr(provider, "provider_id", None)
        if not isinstance(provider_id, str) or not provider_id:
            raise ValueError("Provider requires a nonempty provider_id")
        if provider_id in self._providers:
            raise ValueError(f"Provider already registered: {provider_id}")
        if not callable(getattr(provider, "complete", None)):
            raise ValueError("Provider must implement complete()")
        self._providers[provider_id] = provider

    def get(self, provider_id):
        try:
            return self._providers[provider_id]
        except KeyError as exc:
            raise ProviderError(f"Provider is not available: {provider_id}") from exc
