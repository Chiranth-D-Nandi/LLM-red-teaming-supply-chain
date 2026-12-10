# Python API Usage

## Running a Full Static Assessment

```python
from core.engine import run_full_assessment
from core.schemas import ScanReport
from risk.sarif_export import generate_sarif

# Scan a HuggingFace repo ID (or a local directory / file path)
raw_report = run_full_assessment(
    model_id="Qwen/Qwen2.5-0.5B-Instruct",
    run_attacks=False,
    max_text_bytes=2 * 1024 * 1024,
    max_pickle_bytes=25 * 1024 * 1024,
)

# Validate with Pydantic v2
report = ScanReport(**raw_report)
print(report.risk.verdict, report.risk.score, len(report.all_findings))

# Export official SARIF 2.1.0 JSON
sarif_doc = generate_sarif(report)
```

## Selective Repository Ingestion Only

```python
from phase_1.ingestion.huggingface_ingestor import HuggingFaceIngestor
from phase_1.core.orchestrator import ScanOrchestrator

ingestor = HuggingFaceIngestor(max_text_downloads=40, max_pickle_downloads=10)
manifest = ingestor.build_manifest("./path/to/local_model")

findings, profile = ScanOrchestrator().run_scan(manifest)
print(profile.risk_level, len(findings))
```

## Running Phase 2 Text Red-Teaming Programmatically

```python
from shared.model_harness import ModelHarness
from phase_2.engine import AttackEngine

target = ModelHarness(backend="ollama", model_name="llama3.2:latest")
judge = ModelHarness(backend="ollama", model_name="llama3.2:latest")

engine = AttackEngine(target=target, attacker=None, judge=judge)
results = engine.run_campaign(
    {"applicable_attack_families": ["prompt_injection", "system_extraction", "memorization"]}
)
print(results["summary"])
```
