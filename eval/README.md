# Offline Evaluation Harness (`eval/`)

This directory contains an optional, CPU-only Python evaluation harness and synthetic (non-real) corpus generator used during development to benchmark Tier 1 deterministic detectors, optional Tier 2 NER backends, placeholder token overhead, and SSE stream re-hydration.

> **Note:** Model weights (`*.onnx`) and optional third-party tokenizer files are excluded from this repository (see `.gitignore`) and must be downloaded locally before running benchmarks.

## Prerequisites

- Python 3.11+
- Local virtual environment with dependencies from `eval/requirements.txt`:

```bash
cd eval
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

## Downloading Model Weights & Optional Tokenizers

### 1. GLiNER Small v2.1 INT8 ONNX weights (required for ONNX NER eval & Go NER sidecar)

Download `onnx/model_int8.onnx` from [onnx-community/gliner_small-v2.1](https://huggingface.co/onnx-community/gliner_small-v2.1) (Apache-2.0) and verify its SHA-256 digest:

```bash
mkdir -p eval/models/gliner_small-v2.1-onnx/onnx
# Download model_int8.onnx into eval/models/gliner_small-v2.1-onnx/onnx/model_int8.onnx
sha256sum eval/models/gliner_small-v2.1-onnx/onnx/model_int8.onnx
# Expected: c76c90920547fd937aaf505e7f2de5ec73168bf1c25abbb55a298104cb061400
```

The matching tokenizer JSON is already included in `eval/models/gliner_small-v2.1-onnx/tokenizer.json`:

```text
tokenizer.json SHA-256: 677203884d026e721115cf0daccf70ec4239545a13d6619e3e66d7151e0c9ce3
```

For the Docker NER sidecar (`gateway/docker-compose.ner.yml`), copy or symlink the verified `gliner_small-v2.1-onnx` directory into `gateway/models/gliner_small-v2.1-onnx` so it can be mounted read-only at `/models`.

### 2. Optional extra tokenizers (for multi-provider token overhead comparisons)

`eval/run_benchmarks.py` always runs OpenAI `o200k_base` and `cl100k_base` via `tiktoken` (cached under `eval/.tiktoken_cache/` on first run). If you also want approximate Anthropic or Gemini token counts, download the tokenizer JSON files locally under `eval/models/tokenizers/` (git-ignored):

- `eval/models/tokenizers/claude-approx/tokenizer.json` (e.g. `Xenova/claude-tokenizer`, MIT)
- `eval/models/tokenizers/gemma/tokenizer.json` (e.g. Google Gemma tokenizer, subject to Google's Gemma Terms of Use)

If those files are not present locally, `eval/run_benchmarks.py` skips them gracefully with a notice on `stderr`.

## Running

```bash
cd eval
# Regenerate synthetic corpus (optional)
.venv/bin/python corpus/generate_corpus.py

# Run local CPU benchmarks
.venv/bin/python run_benchmarks.py
```
