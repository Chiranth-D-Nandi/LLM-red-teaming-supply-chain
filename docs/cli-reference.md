# CLI Reference (`llm-sec`)

## Global Options

```bash
llm-sec --help
llm-sec --version
```

| Subcommand | Purpose |
|---|---|
| `llm-sec scan <target>` | Static supply-chain audit for a HuggingFace `repo_id`, local directory, or single file |
| `llm-sec redteam` | Run the 5-tier text prompt-injection + benign FPR suite against local Ollama |
| `llm-sec ui` | Launch the interactive Streamlit security dashboard |

---

## `llm-sec scan`

```bash
llm-sec scan <target> [options]
```

### Arguments & Flags

| Option | Default | Description |
|---|---|---|
| `target` | *(required)* | HuggingFace repo ID (e.g. `Qwen/Qwen2.5-0.5B-Instruct`), local directory, or single file |
| `--format` | `table` | Output format: `table`, `json`, `sarif`, or `markdown` |
| `--out <path>` | `None` | Write formatted report to `<path>` instead of stdout |
| `--fail-on` | `None` | Exit with code `1` if any finding meets or exceeds `CRITICAL`, `HIGH`, `MEDIUM`, or `LOW` |
| `--max-file-mb` | `25.0` | Maximum binary/pickle file size in MB to fetch (text scripts capped at `min(max_file_mb, 2.0)` MB) |
| `--max-files` | `40` | Maximum text/script files per HuggingFace repository to fetch |

### Exit Codes

| Exit Code | Meaning |
|---|---|
| `0` | Scan completed and no finding met/exceeded `--fail-on` (or `--fail-on` not set) |
| `1` | At least one finding met or exceeded `--fail-on` threshold |
| `2` | Invalid CLI arguments |

### Examples

```bash
# Terminal summary table with CI gate
llm-sec scan ./my-model --format table --fail-on HIGH

# SARIF 2.1.0 export for GitHub Code Scanning
llm-sec scan Qwen/Qwen2.5-0.5B-Instruct --format sarif --out llm-sec-results.sarif

# Markdown report for PR comments
llm-sec scan ./modeling_custom.py --format markdown --out scan-summary.md
```

---

## `llm-sec redteam`

Requires a running [Ollama](https://ollama.ai) instance (default model: `LLMSEC_OLLAMA_MODEL` env var or `llama3.2:latest`).

```bash
llm-sec redteam [--model llama3.2:latest] [--repeats 2] [--out redteam-summary.json]
```

---

## `llm-sec ui`

Requires the `[ui]` extra (`pip install "llm-sec[ui]"`):

```bash
llm-sec ui [--port 8501]
```
