#!/usr/bin/env bash
set -euo pipefail

models=(
  "qwen3.5:4b"
  "qwen2.5-coder:7b-instruct"
  "deepseek-r1:8b"
  "dr-ry/foundation-sec-8b-instruct-chat-GGUF"
)

mkdir -p logs

for model in "${models[@]}"; do
  echo
  echo "===== Pulling: $model ====="
  ollama pull "$model" 2>&1 | tee -a logs/model-downloads.log
done

echo
echo "===== Installed models ====="
ollama list
