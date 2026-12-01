"""Quick static scan entrypoint for a HuggingFace repo ID or local directory."""

from __future__ import annotations

import json
import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from phase_1.core.orchestrator import ScanOrchestrator
from phase_1.ingestion.huggingface_ingestor import HuggingFaceIngestor


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    if not args:
        print("Usage: python phase_1/run_scan.py <hf_repo_id_or_local_dir>")
        return 2

    target = args[0]
    ingestor = HuggingFaceIngestor()
    manifest = ingestor.build_manifest(target)

    print(f"Scanning {target} ({manifest.source_type}, {len(manifest.files)} files)...")
    if manifest.skipped_files:
        print(f"Skipped {len(manifest.skipped_files)} oversized/weight files.")

    orchestrator = ScanOrchestrator()
    findings, threat_profile = orchestrator.run_scan(manifest)
    print(json.dumps({"risk_level": threat_profile.risk_level, "findings": findings}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
