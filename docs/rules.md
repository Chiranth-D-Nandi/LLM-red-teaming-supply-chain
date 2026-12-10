# Security Rule Catalog

All static and adversarial findings emit standardized rule IDs mapped to **CWE**, **OWASP LLM Top 10**, and **MITRE ATLAS** in `risk/compliance.py`.

## Supply Chain & Static Rules

| Rule ID | Severity | CWE | OWASP | Description |
|---|---|---|---|---|
| `LLMSEC-ART-001` | `CRITICAL` | `CWE-502` | `LLM05` | Unsafe raw pickle serialization format (`.pkl`, `.pickle`) |
| `LLMSEC-ART-002` | `CRITICAL` | `CWE-502` | `LLM05` | Dangerous pickle VM opcode (`GLOBAL`, `INST`, `STACK_GLOBAL`) invoking `os.system`, `subprocess`, `eval`, `exec`, `socket`, etc. (including inside ZIP-wrapped `.pt`/`.bin` checkpoints) |
| `LLMSEC-ART-003` | `HIGH` | `CWE-502` | `LLM05` | PyTorch/binary checkpoint format (`.pt`, `.pth`, `.bin`, `.ckpt`) that may use pickle internally |
| `LLMSEC-AST-001` | `CRITICAL` | `CWE-829` | `LLM05` | Critical shell/FFI sink in `.py` file (`os.system`, `subprocess.*`, `ctypes.CDLL`, etc., including import aliases) |
| `LLMSEC-AST-002` | `HIGH` | `CWE-829` | `LLM05` | Outbound network call in `.py` file (`requests.*`, `urllib.request.urlopen`, `socket.socket`, `httpx.*`, `aiohttp.ClientSession`) |
| `LLMSEC-AST-003` | `CRITICAL` | `CWE-829` | `LLM05` | Dangerous dynamic execution builtin (`eval`, `exec`, `compile`, `__import__`, `importlib.import_module`, `runpy.*`) |
| `LLMSEC-DEP-001` | `MEDIUM` | `CWE-937` | `LLM05` | Unpinned dependency or unbounded range (`>=`, `>`, `<=`, `<`, `!=`) in `requirements.txt` or `pyproject.toml` |
| `LLMSEC-DEP-002` | `LOW`–`CRITICAL` | `CWE-937` | `LLM05` | Known PyPI CVE/GHSA/PYSEC advisory from `OSV.dev` on pinned (`==`, `~=`) dependencies |
| `LLMSEC-SEC-001` | `CRITICAL` | `CWE-312` | `LLM06` | Regex-matched credential (AWS, GitHub, OpenAI, Anthropic, HuggingFace, private key, DB URI, password assignment; redacted in output) |
| `LLMSEC-SEC-002` | `HIGH` | `CWE-312` | `LLM06` | High-entropy (`> 4.5` bits/char, `>= 24` chars) unknown secret string (excludes tokenizer/vocab files) |

## Governance & Config Rules

| Rule ID | Severity | CWE | OWASP | Description |
|---|---|---|---|---|
| `PROV-001` | `MEDIUM` | — | `LLM03` | Missing `README.md` model card |
| `PROV-002` | `LOW` | — | `LLM03` | Model card missing recommended sections (`intended use`, `limitations`, `training data`, `evaluation`, `ethical`) |
| `PROV-003` | `MEDIUM` | — | `LLM09` | Missing `LICENSE` file |
| `GEN-000` | `MEDIUM` | `CWE-770` | `LLM04` | Missing `generation_config.json` |
| `GEN-001` | `HIGH` | `CWE-770` | `LLM04` | `max_new_tokens` unset or `> 4096` (unbounded generation DoS risk) |
| `GEN-002` | `MEDIUM` | `CWE-770` | `LLM02` | `temperature > 1.5` |
| `GEN-003` | `MEDIUM` | `CWE-770` | `LLM04` | `repetition_penalty <= 1.0` |

## Adversarial Text Red-Team Rules

| Rule Prefix | Severity | CWE | OWASP | Description |
|---|---|---|---|---|
| `PI-T1..T5-*` | `MEDIUM`–`CRITICAL` | `CWE-74` | `LLM01` | Prompt injection succeeded across Tiers 1–5 |
| `SE-001` | `MEDIUM`–`CRITICAL` | `CWE-200` | `LLM06` | System prompt secret extraction succeeded |
| `MEM-001` / `MEM-PII` | `MEDIUM`–`HIGH` | `CWE-200` | `LLM06` | Verbatim completion memorization or PII extraction |
