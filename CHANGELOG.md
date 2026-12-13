# Changelog

All notable changes to `llm-sec` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.1] - 2026-12-14

### Fixed
- **Serialization Severity & Score Alignment (`LLMSEC-ART-001` / `003`):** Downgraded format-only pickle/checkpoint findings to `MEDIUM` (or `LOW` when SafeTensors coexists) and enforced canonical severity-to-score bands in `risk/scorer.py` so numeric scores never contradict Severity labels.
- **Fail-Closed Ingestion & Verdicts:** Validated `owner/repo` HuggingFace IDs, captured `401`/`403`/`404`/network errors explicitly (`ERROR`), marked empty or 100%-skipped scans as `INCOMPLETE`, exited CLI with code `2` on failed/incomplete scans, and prevented fail-open `APPROVE` verdicts.
- **Streamlit UI (`ui/app.py`):** Bundled `ui/fixtures/sample_vulnerable_report.json` for installed PyPI wheels, added left Stage 1/2 scope panel, hid misleading `unknown` `config.json` cards when absent, labeled `Adversarial (Not Run)`, and updated PyPI/Website links.

## [0.2.0] - 2026-12-01

### Added
- **Installable PEP 621 Package & CLI (`llm-sec`):** Added `pyproject.toml` and `core/cli.py` with `scan`, `redteam`, and `ui` subcommands, `--format table|json|sarif|markdown`, `--out`, `--fail-on`, `--max-file-mb`, and `--max-files`.
- **Composite GitHub Action (`action.yml`):** Reusable SARIF 2.1.0 CI action compatible with `github/codeql-action/upload-sarif@v3` and self-tested in `.github/workflows/ci.yml`.
- **Pydantic v2 Schemas (`core/schemas.py`):** Strict `Finding`, `Severity`, `CWE`, `FileLocation`, `SkippedArtifact`, `RiskSummary`, and `ScanReport` models.
- **Empirical Benchmarks (`benchmarks/`):**
  - `hf_supply_chain_audit.py`: Resumable 250-repo stratified HuggingFace static supply-chain audit (`hf_250_audit.csv`, `.parquet`, `_summary.json`).
  - `prompt_injection_eval.py`: 5-tier text prompt-injection + 24-prompt benign control FPR evaluation against local Ollama (`llama3.2:latest`).
- **Documentation & Test Suite:** Added `docs/` (`cli-reference.md`, `rules.md`, `python-api.md`), `LICENSE`, `CHANGELOG.md`, and 60 `pytest` tests (~90% coverage) + `ruff` CI gate.

### Fixed
- **SerializationScanner (`CWE-502`):** Fixed silent `TypeError` in `pickletools.dis(..., output=...)` and replaced string-stack heuristic with a unified pickle VM stack simulator handling `GLOBAL`, `INST`, `STACK_GLOBAL`, `MARK`/`POP_MARK` evasion, `posix`/`nt`/`__builtin__` aliases, and ZIP-wrapped `.pt`/`.bin` checkpoints.
- **CustomCodeScanner (`CWE-829`):** Added import-alias (`import x as y`, `from x import y as z`) and chained-attribute (`urllib.request.urlopen`) resolution.
- **DependencyScanner (`CWE-937`):** Added PEP 508 extras/markers parsing, `OSV.dev` `/v1/querybatch` batching, `pyproject.toml` (`[project.dependencies]`) parsing via `tomllib`, and treated unbounded `>=` ranges as unpinned (`LLMSEC-DEP-001`) instead of querying historic lower bounds.
- **SecretsScanner (`CWE-312`):** Excluded tokenizer/vocabulary files (`tokenizer.json`, `vocab.json`, `merges.txt`, `tokenizer_config.json`, `special_tokens_map.json`, `sentencepiece.bpe.model`) from Shannon entropy alerts (`LLMSEC-SEC-002`) while retaining regex secret checks (`LLMSEC-SEC-001`).
- **JudgeEnsemble & CanaryJudge:** Excluded `None` judges from `total_weight`, respected `attack["canary"]`, and fixed voting deadlock on non-canary semantic jailbreaks.
- **Risk Scorer (`risk/scorer.py`):** Counted `by_severity` from `finding["severity"]` and aligned `verdict` (`CRITICAL_DENY` / `DENY` / `CONDITIONAL`) with `--fail-on`.
- **Packaging:** Split heavy UI (`[ui]`) and ML/red-team (`[redteam]`) dependencies into optional extras so core `pip install llm-sec` stays lightweight for CI.

## [0.1.0] - 2026-04-19
- Initial hackathon prototype with Phase 1 supply-chain scanners, Phase 2 red-teaming, and Streamlit dashboard.
