#!/usr/bin/env bash
set -euo pipefail

models=(
  "qwen3.5:4b"
  "qwen2.5-coder:7b-instruct"
  "deepseek-r1:8b"
  "qwen2.5:7b"
)

mkdir -p logs

for model in "${models[@]}"; do
  echo
  echo "===== Pulling: $model ====="
  ollama pull "$model" 2>&1 | tee -a logs/model-downloads.log
done

if [[ -f models/foundation-sec/Modelfile && -f models/foundation-sec/foundation-sec-1.1-8b-instruct-q4_k_m.gguf ]]; then
  echo
  echo "===== Creating local model: foundation-sec:1.1 ====="
  ollama create foundation-sec:1.1 -f models/foundation-sec/Modelfile 2>&1 | tee -a logs/model-downloads.log
else
  echo "Foundation-Sec local GGUF/Modelfile not present; security role will need another configured model." >&2
fi

echo
echo "===== Installed models ====="
ollama list
