# Local inference status

The saved [`results.json`](results.json) and [`report.md`](report.md) are a context-only comparison. The model answer benchmark did not produce a valid, comparable four-mode answer set.

An earlier paired run with the previous version of the question returned malformed answer JSON in every mode. Observed wall-clock time was 80.85 seconds for raw-source, 64.96 seconds for wiki-only, 14.30 seconds for combined, and 55.53 seconds for evidence-assisted. Those timings are diagnostic only; that question version and context policy differ from the saved context-only result.

A later attempt using the current case stalled in the local Ollama response read. It was manually interrupted after several minutes and did not save per-mode answers. Therefore factual correctness, answer citation entailment, answer completeness, and answer uncertainty handling remain unscored.

The successfully generated one-record CWE synthesis page records Ollama metrics of 112.263 seconds, 704 prompt tokens, and 228 output tokens in its frontmatter. These metrics are not a four-mode RAG comparison. KRONOS's current Ollama wrapper does not record peak RAM or GPU use, so hardware resource peaks are unavailable.
