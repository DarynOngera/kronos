# KRONOS Answer-Quality Benchmark

Run: 2026-12-21T07:42:36.700511+00:00
Dataset SHA-256: `f212198ab16dcf77beaac1c8845eec6f8994a1421d5ca3f647181db16ace1528`

This context-only run compares supplied evidence without invoking Ollama.

| Mode | Context evidence completeness | Citation support (structural) | Uncertainty proxy | Latency (s) | Prompt tokens | Output tokens |
|---|---:|---:|---:|---:|---:|---:|
| raw-source | 0.50 | n/a | n/a | n/a | n/a | n/a |
| wiki-only | 1.00 | n/a | n/a | n/a | n/a | n/a |
| combined | 1.00 | n/a | n/a | n/a | n/a | n/a |
| evidence-assisted | 1.00 | n/a | n/a | n/a | n/a | n/a |

## Manual review rubric

Each answer has four 0–2 score fields in `results.json`: factual correctness, citation entailment, answer completeness, and uncertainty handling. They are null until a human reviewer fills them. The automated citation score checks citation IDs only; it does not prove that a cited source supports a claim.

## Inference status

See [inference status and latency notes](inference-status.md). The saved context-only table does not represent model answer quality.

## Per-mode notes

- **raw-source**: retrieval-context comparison only; no answer generation run.
- **wiki-only**: retrieval-context comparison only; no answer generation run.
- **combined**: retrieval-context comparison only; no answer generation run.
- **evidence-assisted**: retrieval-context comparison only; no answer generation run.
