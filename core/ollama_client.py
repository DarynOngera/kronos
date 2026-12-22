import json
import time
import urllib.request
import urllib.error
import warnings
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONFIG = json.loads((ROOT / "config/models.json").read_text())


class OllamaError(RuntimeError):
    """Base class for local Ollama availability and inference failures."""


class OllamaUnavailable(OllamaError):
    pass


class ModelUnavailable(OllamaError):
    pass


class InferenceError(OllamaError):
    pass


def installed_models():
    url = CONFIG["ollama"]["base_url"] + "/api/tags"
    req = urllib.request.Request(url)
    try:
        with urllib.request.urlopen(req, timeout=15) as response:
            data = json.loads(response.read())
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise OllamaUnavailable(
            f"Cannot reach local Ollama at {CONFIG['ollama']['base_url']}: {exc}"
        ) from exc
    except (ValueError, KeyError) as exc:
        raise OllamaUnavailable(f"Ollama returned invalid model-list JSON: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("models", []), list):
        raise OllamaUnavailable("Ollama returned an invalid model-list structure")
    return [model["name"] for model in data.get("models", [])
            if isinstance(model, dict) and isinstance(model.get("name"), str)]


def select_model(role="general"):
    requested = CONFIG["roles"].get(
        role, CONFIG["default"]
    )

    available = installed_models()

    if requested in available:
        return requested

    # Ollama may report tags with or without :latest.
    if requested + ":latest" in available:
        return requested + ":latest"

    fallback = CONFIG["default"]

    if fallback in available:
        warnings.warn(
            f"Model for role '{role}' ({requested}) is unavailable; falling back to "
            f"configured default '{fallback}'.",
            RuntimeWarning, stacklevel=2,
        )
        return fallback

    raise ModelUnavailable(
        f"No suitable model installed for role '{role}'. Requested: {requested}; "
        f"configured default: {fallback}. Run `ollama pull {requested}` or update config/models.json."
    )


def configured_context_size(role="general"):
    return int(CONFIG.get("context_sizes", {}).get(role,
               CONFIG.get("context_sizes", {}).get("general", 8192)))


def chat(prompt, role="general", system=None, *, num_ctx=None, num_predict=None,
         json_mode=False, think=None):
    model = select_model(role)

    payload = {
        "model": model,
        "stream": False,
        "keep_alive": CONFIG["ollama"].get("keep_alive", "1m"),
        "messages": [
            {
                "role": "system",
                "content": system or
                "You are a defensive security analysis assistant. "
                "Use only supplied evidence. Never invent scan results. "
                "Separate observations, hypotheses and recommendations. "
                "Do not claim a vulnerability is confirmed without evidence."
            },
            {
                "role": "user",
                "content": prompt
            }
        ],
        "options": {
            "temperature": 0.2,
            "num_ctx": int(num_ctx or configured_context_size(role)),
            "num_predict": int(num_predict or CONFIG.get("num_predict", 1024)),
        }
    }
    if json_mode:
        payload["format"] = "json"
    if think is None:
        think = CONFIG.get("thinking", {}).get(role)
    if think is not None:
        payload["think"] = bool(think)

    url = CONFIG["ollama"]["base_url"] + "/api/chat"

    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"}
    )

    started = time.monotonic()
    try:
        with urllib.request.urlopen(
            req, timeout=CONFIG["ollama"]["timeout"]
        ) as response:
            result = json.loads(response.read())
    except urllib.error.HTTPError as exc:
        detail = exc.read(2000).decode("utf-8", errors="replace")
        raise InferenceError(
            f"Ollama chat returned HTTP {exc.code}: {detail or exc.reason}"
        ) from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise OllamaUnavailable(f"Ollama chat request failed: {exc}") from exc
    except (ValueError, KeyError) as exc:
        raise InferenceError(f"Ollama returned invalid response JSON: {exc}") from exc
    message = result.get("message") if isinstance(result, dict) else None
    if not isinstance(message, dict) or not isinstance(message.get("content"), str):
        raise InferenceError("Ollama response did not contain message.content text")

    return {
        "model": model,
        "response": message["content"],
        "metrics": {
            "elapsed_seconds": round(time.monotonic() - started, 3),
            "total_duration": result.get("total_duration"),
            "prompt_eval_count": result.get("prompt_eval_count"),
            "eval_count": result.get("eval_count"),
            "eval_duration": result.get("eval_duration")
        }
    }
