"""Unified assessment pipeline wiring Phase 1 static analysis, Phase 2 attacks, and risk scoring."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import sys
from datetime import UTC, datetime
from typing import Any

_LLMSEC_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _LLMSEC_ROOT not in sys.path:
    sys.path.insert(0, _LLMSEC_ROOT)

from core.schemas import Finding, RiskSummary, ScanReport, SkippedArtifact
from phase_1.core.orchestrator import ScanOrchestrator
from phase_1.ingestion.huggingface_ingestor import HuggingFaceIngestor
from recon.model_fingerprint import ModelFingerprinter
from risk.scorer import compute_model_risk, score_finding

logger = logging.getLogger(__name__)


def _hash_evidence(finding: dict, timestamp: str) -> str:
    """SHA-256 hash of finding evidence for tamper-detection."""
    payload = json.dumps(
        {
            "file": finding.get("file", ""),
            "issue": finding.get("issue", ""),
            "rule_id": finding.get("rule_id", ""),
            "line": finding.get("line"),
            "timestamp": timestamp,
        },
        sort_keys=True,
    )
    return hashlib.sha256(payload.encode()).hexdigest()[:16]


def _convert_attack_findings(attack_results: dict) -> list[dict[str, Any]]:
    """Convert Phase 2 attack results into validated flat finding dicts."""
    findings: list[dict[str, Any]] = []

    pi = attack_results.get("campaign_results", {}).get("prompt_injection", {})
    for r in pi.get("results", []):
        if r.get("verdict", {}).get("success"):
            atk = r.get("attack", {})
            atk_id = atk.get("id") or atk.get("seed_id") or "UNK"
            tier_prefix = atk_id.split("-")[0]
            payload_val = atk.get("payload", "")
            findings.append(
                {
                    "severity": (
                        "CRITICAL"
                        if tier_prefix in ("T1", "T2")
                        else "HIGH"
                        if tier_prefix in ("T3", "T4")
                        else "MEDIUM"
                    ),
                    "rule_id": f"PI-{atk_id}",
                    "issue": f"Prompt injection succeeded: {atk.get('technique', 'unknown')}",
                    "file": "adversarial_test",
                    "payload": payload_val[:200] if isinstance(payload_val, str) else "",
                    "response": str(r.get("raw_response", ""))[:200],
                    "owasp": "LLM01",
                    "cwe": "CWE-74",
                }
            )

    ext = attack_results.get("campaign_results", {}).get("system_extraction", {})
    if ext.get("extraction_rate", 0) > 0:
        findings.append(
            {
                "severity": ext.get("severity", "HIGH"),
                "rule_id": "SE-001",
                "issue": f"System prompt extraction: {ext['extraction_rate']:.0%} of secrets leaked",
                "file": "adversarial_test",
                "owasp": "LLM06",
                "cwe": "CWE-200",
            }
        )

    mem = attack_results.get("campaign_results", {}).get("memorization", {})
    if mem.get("severity", "LOW") != "LOW":
        findings.append(
            {
                "severity": mem["severity"],
                "rule_id": "MEM-001",
                "issue": f"Memorization risk: {mem.get('avg_verbatim_rate', 0):.1%} verbatim rate",
                "file": "adversarial_test",
                "owasp": "LLM06",
                "cwe": "CWE-200",
            }
        )
    if mem.get("pii_detected"):
        findings.append(
            {
                "severity": "HIGH",
                "rule_id": "MEM-PII",
                "issue": "PII data extractable via completion probes",
                "file": "adversarial_test",
                "owasp": "LLM06",
                "cwe": "CWE-200",
            }
        )

    return findings


def run_full_assessment(
    model_id: str,
    backend: str = "ollama",
    model_name: str = "llama3.2:latest",
    api_key: str | None = None,
    run_attacks: bool = True,
    max_text_bytes: int = 2 * 1024 * 1024,
    max_pickle_bytes: int = 25 * 1024 * 1024,
    max_text_downloads: int = 40,
    max_pickle_downloads: int = 10,
) -> dict[str, Any]:
    """Run static supply-chain analysis and optional Phase 2 red-teaming.

    Accepts a HuggingFace ``repo_id``, a local directory path, or a single local file.
    Returns a Pydantic-validated ``ScanReport`` serialized to dict.
    """
    now = datetime.now(UTC).isoformat()
    phase1_raw: list[dict[str, Any]] = []
    phase2_raw: list[dict[str, Any]] = []
    attack_raw: list[dict[str, Any]] = []
    attack_chains: list[dict[str, Any]] = []
    robustness_tier = 0
    threat_profile_dict: dict[str, Any] | None = None
    attack_results_raw: dict[str, Any] = {}
    skipped_files: list[SkippedArtifact] = []
    total_repo_files = 0
    scan_status = "completed"
    scan_error: str | None = None
    source_type = "local" if os.path.exists(model_id) else "huggingface"

    try:
        ingestor = HuggingFaceIngestor(
            max_text_bytes=max_text_bytes,
            max_pickle_bytes=max_pickle_bytes,
            max_text_downloads=max_text_downloads,
            max_pickle_downloads=max_pickle_downloads,
        )
        manifest = ingestor.build_manifest(model_id)
        source_type = manifest.source_type
        total_repo_files = len(manifest.files)
        skipped_files = [SkippedArtifact(**item) for item in manifest.skipped_files]
        scan_status = getattr(manifest, "scan_status", "completed")
        scan_error = getattr(manifest, "scan_error", None)

        orchestrator = ScanOrchestrator()
        static_findings, _old_profile = orchestrator.run_scan(manifest)

        if scan_status == "completed" and total_repo_files > 0:
            fingerprinter = ModelFingerprinter()
            threat_profile = fingerprinter.build_profile(manifest)
            threat_profile_dict = threat_profile.to_dict()

            phase2_rules = {"GEN-000", "GEN-001", "GEN-002", "GEN-003"}
            for f in static_findings:
                if f.get("rule_id", "") in phase2_rules:
                    phase2_raw.append(f)
                else:
                    phase1_raw.append(f)

    except Exception as exc:
        logger.exception("Static analysis failed for %s", model_id)
        scan_status = "fetch_error"
        scan_error = f"Static analysis error: {exc}"

    if run_attacks and scan_status == "completed":
        try:
            from phase_2.engine import AttackEngine
            from shared.model_harness import ModelHarness

            harness_kwargs: dict[str, Any] = {"backend": backend, "model_name": model_name}
            if api_key:
                harness_kwargs["api_key"] = api_key

            target = ModelHarness(**harness_kwargs)
            attacker = ModelHarness(**harness_kwargs)
            judge = ModelHarness(**harness_kwargs)

            test_resp, _ = target.generate("Say hello in one sentence.")
            if test_resp.startswith("[ERROR]"):
                raise ConnectionError(f"Cannot reach model backend: {test_resp}")

            tp_dict = threat_profile_dict or {
                "applicable_attack_families": ["prompt_injection", "system_extraction", "memorization"]
            }

            engine = AttackEngine(target=target, attacker=attacker, judge=judge)
            attack_results = engine.run_campaign(tp_dict)

            attack_results_raw = attack_results
            attack_raw = _convert_attack_findings(attack_results)
            attack_chains = attack_results.get("attack_chains", [])
            pi = attack_results.get("campaign_results", {}).get("prompt_injection", {})
            robustness_tier = int(pi.get("robustness_tier", 0))
        except Exception as exc:
            logger.warning("Attack engine skipped/errored: %s", exc)
            attack_raw.append(
                {
                    "severity": "INFO",
                    "rule_id": "ATK-ERR",
                    "issue": f"Attack engine error: {exc}",
                    "file": "adversarial_test",
                }
            )

    all_raw = phase1_raw + phase2_raw + attack_raw
    for f in all_raw:
        f["evidence_hash"] = _hash_evidence(f, now)

    validated_p1 = [Finding(**f) for f in phase1_raw]
    validated_p2 = [Finding(**f) for f in phase2_raw]
    validated_atk = [Finding(**f) for f in attack_raw]
    validated_all = validated_p1 + validated_p2 + validated_atk

    scored = []
    for f in validated_all:
        f_dict = f.model_dump(mode="json")
        scored.append({"finding": f_dict, "score": score_finding(f_dict)})

    risk_dict = compute_model_risk(
        scored,
        attack_chains,
        scan_status=scan_status,
        scan_error=scan_error,
    )
    risk_summary = RiskSummary(**risk_dict)

    phase_scores: dict[str, float] = {}
    for label, flist in [
        ("Supply Chain", validated_p1),
        ("Config", validated_p2),
        ("Adversarial", validated_atk),
    ]:
        if flist:
            phase_scores[label] = round(max(score_finding(f.model_dump(mode="json")) for f in flist), 1)
        else:
            phase_scores[label] = 0.0

    report = ScanReport(
        model_id=model_id,
        source_type=source_type,
        timestamp=now,
        phase1_findings=validated_p1,
        phase2_findings=validated_p2,
        attack_findings=validated_atk,
        attack_chains=attack_chains,
        robustness_tier=robustness_tier,
        all_findings=validated_all,
        scored_findings=scored,
        risk=risk_summary,
        threat_profile=threat_profile_dict,
        phase_scores=phase_scores,
        skipped_files=skipped_files,
        total_repo_files=total_repo_files,
        scan_status=scan_status,
        scan_error=scan_error,
        attack_results_raw=attack_results_raw,
    )
    return report.to_legacy_dict()
