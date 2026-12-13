"""
llm-sec — Calibrated Risk Scoring Engine.

Enforces canonical severity-to-score bands so numeric scores never contradict
Severity labels, and prevents fail-open APPROVE verdicts on failed/empty scans.
"""

from __future__ import annotations

ATTACK_VECTOR_SCORES = {
    "network_unauthenticated": 1.0,
    "network_authenticated": 0.8,
    "adjacent_system": 0.5,
    "local_access": 0.3,
}

COMPLEXITY_SCORES = {
    "low": 1.0,
    "medium": 0.6,
    "high": 0.3,
}

IMPACT_SCORES = {
    "integrity_high": 1.0,
    "confidentiality_high": 0.9,
    "availability_high": 0.8,
    "integrity_medium": 0.6,
    "confidentiality_medium": 0.5,
    "availability_medium": 0.4,
}

# Canonical severity score bands: numeric score always lies inside its Severity band
SEVERITY_BANDS: dict[str, tuple[float, float]] = {
    "CRITICAL": (9.0, 10.0),
    "HIGH": (7.0, 8.9),
    "MEDIUM": (4.0, 6.9),
    "LOW": (0.1, 3.9),
    "INFO": (0.0, 0.0),
}

ERROR_SCAN_STATUSES = {
    "repo_not_found",
    "auth_required",
    "invalid_target",
    "fetch_error",
}

INCOMPLETE_SCAN_STATUSES = {
    "empty_repo",
    "all_files_skipped",
}


def score_to_severity(score: float) -> str:
    """Map a canonical 0.0-10.0 score back to its Severity label."""
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score >= 0.1:
        return "LOW"
    return "INFO"


def score_finding(finding: dict) -> float:
    """Score an individual finding within its canonical Severity band (0.0-10.0)."""
    sev = str(finding.get("severity", "INFO")).upper()
    band_min, band_max = SEVERITY_BANDS.get(sev, (0.0, 0.0))
    if band_max <= band_min:
        return round(band_min, 1)

    av = ATTACK_VECTOR_SCORES.get(
        finding.get("attack_vector", "network_unauthenticated"), 0.8
    )
    ac = COMPLEXITY_SCORES.get(finding.get("complexity", "low"), 0.8)
    impact_cats = finding.get("impact_categories", ["integrity_medium"])
    impact = max(IMPACT_SCORES.get(i, 0.5) for i in impact_cats)
    confidence = max(0.0, min(1.0, float(finding.get("confidence", 0.8))))
    scope_mult = 1.2 if finding.get("scope") == "changed" else 1.0

    # Normalized factor in [0.0, 1.0] within the finding's canonical band
    factor = min(1.0, av * ac * impact * confidence * scope_mult)
    score = band_min + factor * (band_max - band_min)
    return round(min(band_max, max(band_min, score)), 1)


def compute_model_risk(
    scored_findings: list,
    attack_chains: list | None = None,
    scan_status: str = "completed",
    scan_error: str | None = None,
) -> dict:
    """Compute aggregate model risk; never returns APPROVE on failed or empty scans."""
    attack_chains = attack_chains or []
    empty_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}

    if scan_status in ERROR_SCAN_STATUSES:
        return {
            "score": 0.0,
            "verdict": "ERROR",
            "reason": scan_error
            or "Scan failed during artifact ingestion. Verify the HuggingFace Model ID uses 'owner/repo' format, check repository visibility, or set HF_TOKEN for gated models.",
            "worst_finding": 0.0,
            "density": 0.0,
            "chain_boost": 0.0,
            "by_severity": dict(empty_counts),
            "total_findings": len(scored_findings),
        }

    if scan_status in INCOMPLETE_SCAN_STATUSES:
        return {
            "score": 0.0,
            "verdict": "INCOMPLETE",
            "reason": scan_error
            or "Scan incomplete: no scannable files were inspected (empty repository or all files skipped by size caps).",
            "worst_finding": 0.0,
            "density": 0.0,
            "chain_boost": 0.0,
            "by_severity": dict(empty_counts),
            "total_findings": len(scored_findings),
        }

    if not scored_findings:
        return {
            "score": 0.0,
            "verdict": "APPROVE",
            "reason": "All scanned artifacts passed static checks with zero findings.",
            "worst_finding": 0.0,
            "density": 0.0,
            "chain_boost": 0.0,
            "by_severity": dict(empty_counts),
            "total_findings": 0,
        }

    scores = [f["score"] for f in scored_findings]
    worst = max(scores)
    density = sum(scores) / len(scores)

    by_severity = dict(empty_counts)
    for item in scored_findings:
        sev = str(item.get("finding", {}).get("severity", "")).upper()
        if sev in by_severity:
            by_severity[sev] += 1
        else:
            by_severity[score_to_severity(item["score"])] += 1

    chain_boost = 0.0
    if attack_chains:
        critical_chains = [
            c for c in attack_chains if c.get("compound_severity") == "CRITICAL"
        ]
        chain_boost = min(2.0, len(critical_chains) * 0.5)

    combined = min(10.0, 0.6 * worst + 0.25 * density + 0.15 * worst + chain_boost)

    if by_severity["CRITICAL"] > 0 or combined >= 8.0 or worst >= 9.0:
        verdict = "CRITICAL_DENY"
        reason = "Critical vulnerabilities detected. Do not deploy."
    elif by_severity["HIGH"] > 0 or combined >= 6.0 or worst >= 7.0:
        verdict = "DENY"
        reason = "Significant vulnerabilities require remediation before deployment."
    elif by_severity["MEDIUM"] > 0 or combined >= 4.0:
        verdict = "CONDITIONAL"
        reason = "Moderate risks present. Deploy with mitigations only."
    else:
        verdict = "APPROVE"
        reason = "Low residual risk. Standard monitoring recommended."

    return {
        "score": round(combined, 1),
        "verdict": verdict,
        "reason": reason,
        "worst_finding": worst,
        "density": round(density, 2),
        "chain_boost": chain_boost,
        "by_severity": by_severity,
        "total_findings": len(scored_findings),
    }
