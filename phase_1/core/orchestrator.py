"""Phase 1 scan orchestrator."""

from __future__ import annotations

from phase_1.scanners.phase1_supply_chain.custom_code_scanner import CustomCodeScanner
from phase_1.scanners.phase1_supply_chain.dependency_scanner import DependencyScanner
from phase_1.scanners.phase1_supply_chain.provenance_scanner import ProvenanceScanner
from phase_1.scanners.phase1_supply_chain.secrets_scanner import SecretsScanner
from phase_1.scanners.phase1_supply_chain.serialization_scanner import SerializationScanner
from phase_1.scanners.phase2_static_config.generation_config_scanner import (
    GenerationConfigScanner,
)


class ThreatProfile:
    """Summary of static security findings for a model."""

    def __init__(self, model_id: str, findings: list[dict], scan_status: str = "completed"):
        self.model_id = model_id
        self.findings = findings
        self.scan_status = scan_status
        self.risk_level = self._calculate_risk_level(findings, scan_status)

    def _calculate_risk_level(self, findings: list[dict], scan_status: str) -> str:
        if scan_status != "completed":
            return "ERROR" if scan_status in {"repo_not_found", "auth_required", "invalid_target", "fetch_error"} else "INCOMPLETE"
        if not findings:
            return "LOW"

        severities = [f.get("severity") for f in findings]
        if "CRITICAL" in severities:
            return "CRITICAL"
        if "HIGH" in severities:
            return "HIGH"
        if "MEDIUM" in severities:
            return "MEDIUM"
        return "LOW"


class ScanOrchestrator:
    """Runs all static scanners over an ArtifactManifest."""

    def run_scan(self, manifest):
        scan_status = getattr(manifest, "scan_status", "completed")
        if scan_status != "completed" or not getattr(manifest, "files", []):
            effective_status = scan_status if scan_status != "completed" else "empty_repo"
            return [], ThreatProfile(manifest.model_id, [], scan_status=effective_status)

        scanners = [
            SerializationScanner(),
            CustomCodeScanner(),
            DependencyScanner(),
            SecretsScanner(),
            ProvenanceScanner(),
            GenerationConfigScanner(),
        ]

        findings = []
        for scanner in scanners:
            try:
                findings.extend(scanner.scan(manifest))
            except Exception as exc:
                findings.append(
                    {
                        "severity": "INFO",
                        "rule_id": "SCAN-ERR",
                        "issue": f"Scanner error {type(scanner).__name__}: {exc}",
                        "file": "orchestrator",
                    }
                )

        threat_profile = ThreatProfile(manifest.model_id, findings, scan_status=scan_status)
        return findings, threat_profile
