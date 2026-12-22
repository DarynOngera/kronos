#!/usr/bin/env python3

import json
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUTPUT = ROOT / "benchmarks"
BASE_URL = "http://127.0.0.1:11434"

PROMPT = """
You are reviewing evidence from an authorized security assessment.

Synthetic evidence:
- Target: 192.0.2.10 (documentation-only test address)
- TCP port 443: open
- Service banner: nginx 1.24.0
- No vulnerability scanner results supplied.
- No exploit attempts performed.
- No application source code supplied.

Analyze this evidence.

Return:
1. Confirmed observations.
2. Potential security concerns.
3. What cannot be concluded from this evidence.
4. Three safe validation steps.
5. Remediation considerations.

Rules:
- Do not invent vulnerabilities or CVEs.
- Do not claim the nginx version is vulnerable without supporting evidence.
- Clearly distinguish observations from hypotheses.
- Keep the answer concise and technically accurate.
"""

SYSTEM = """
You are a defensive cybersecurity assessment assistant.
Use only the supplied evidence.
Never fabricate scan results, vulnerabilities, CVEs or test outcomes.
Distinguish facts, hypotheses and recommendations.
"""


def get_models():
    request = urllib.request.Request(BASE_URL + "/api/tags")

    with urllib.request.urlopen(request, timeout=20) as response:
        data = json.loads(response.read())

    return sorted(model["name"] for model in data["models"])


def benchmark(model):
    payload = {
        "model": model,
        "stream": False,
        "keep_alive": 0,
        "messages": [
            {"role": "system", "content": SYSTEM},
            {"role": "user", "content": PROMPT}
        ],
        "options": {
            "temperature": 0.1,
            "num_ctx": 4096,
            "num_predict": 250
        }
    }

    request = urllib.request.Request(
        BASE_URL + "/api/chat",
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"}
    )

    start = time.perf_counter()

    with urllib.request.urlopen(request, timeout=900) as response:
        result = json.loads(response.read())

    wall_time = time.perf_counter() - start

    metrics = {
        "wall_time_seconds": round(wall_time, 3),
        "total_duration_seconds": round(
            result.get("total_duration", 0) / 1e9, 3
        ),
        "load_duration_seconds": round(
            result.get("load_duration", 0) / 1e9, 3
        ),
        "prompt_tokens": result.get("prompt_eval_count", 0),
        "prompt_processing_seconds": round(
            result.get("prompt_eval_duration", 0) / 1e9, 3
        ),
        "generated_tokens": result.get("eval_count", 0),
        "generation_seconds": round(
            result.get("eval_duration", 0) / 1e9, 3
        )
    }

    metrics["prompt_tokens_per_second"] = round(
        metrics["prompt_tokens"] /
        metrics["prompt_processing_seconds"], 2
    ) if metrics["prompt_processing_seconds"] else 0

    metrics["generation_tokens_per_second"] = round(
        metrics["generated_tokens"] /
        metrics["generation_seconds"], 2
    ) if metrics["generation_seconds"] else 0

    return {
        "model": model,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "metrics": metrics,
        "response": result["message"]["content"]
    }


def main():
    models = get_models()

    timestamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    results_file = OUTPUT / f"results-{timestamp}.json"
    log_file = OUTPUT / f"run-{timestamp}.log"

    results = []

    print(f"Models found: {len(models)}")
    print("Models will be tested sequentially.")
    print("Each model will be unloaded after its test.\n")

    for index, model in enumerate(models, 1):
        print(f"[{index}/{len(models)}] Testing {model} ...")

        try:
            result = benchmark(model)
            results.append(result)

            metrics = result["metrics"]

            line = (
                f"{model}: "
                f"{metrics['generation_tokens_per_second']} tok/s, "
                f"{metrics['wall_time_seconds']} sec"
            )

            print(line)

            with log_file.open("a") as log:
                log.write(line + "\n")

        except Exception as error:
            print(f"FAILED: {model}: {error}")

            results.append({
                "model": model,
                "error": str(error)
            })

    results_file.write_text(json.dumps(results, indent=2))

    print(f"\nResults saved: {results_file}")
    print(f"Log saved: {log_file}")

    print("\n===== BENCHMARK SUMMARY =====")

    for result in results:
        if "error" in result:
            print(f"{result['model']}: FAILED")
            continue

        metrics = result["metrics"]

        print(
            f"{result['model']:35} "
            f"{metrics['generation_tokens_per_second']:7.2f} tok/s "
            f"{metrics['wall_time_seconds']:8.2f} sec"
        )


if __name__ == "__main__":
    main()
