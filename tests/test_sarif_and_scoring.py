"""Tests for Pydantic v2 schemas, SARIF 2.1.0 validation, risk scoring, and compliance."""

from __future__ import annotations

import json
from pathlib import Path

import jsonschema
import pytest
from pydantic import ValidationError

from core.schemas import CWE, FileLocation, Finding, ScanReport, Severity
from risk.compliance import map_compliance
from risk.sarif_export import generate_sarif
from risk.scorer import compute_model_risk, score_finding, score_to_severity

FIXTURES_DIR = Path(__file__).parent / "fixtures"


def test_pydantic_schemas_validation():
    f = Finding(
        severity="critical",
        rule_id="LLMSEC-ART-002",
        issue="Pickle executes os.system",
        file="model.pkl",
        line=1,
        cwe="CWE-502",
    )
    assert f.severity == Severity.CRITICAL
    assert f.to_location() == FileLocation(file="model.pkl", line=1)
    assert f.to_cwe() == CWE(id="CWE-502")

    with pytest.raises(ValidationError):
        CWE(id="INVALID-502")


def test_sarif_export_validates_against_official_schema():
    schema_path = FIXTURES_DIR / "sarif-schema-2.1.0.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))

    sample_path = FIXTURES_DIR / "sample_vulnerable_report.json"
    sample_report = json.loads(sample_path.read_text(encoding="utf-8"))

    sarif_doc = generate_sarif(sample_report)
    jsonschema.validate(instance=sarif_doc, schema=schema)
    assert sarif_doc["version"] == "2.1.0"
    assert len(sarif_doc["runs"][0]["results"]) == len(sample_report["all_findings"])


def test_sarif_export_accepts_pydantic_scan_report():
    schema = json.loads((FIXTURES_DIR / "sarif-schema-2.1.0.json").read_text(encoding="utf-8"))
    report = ScanReport(
        model_id="test/model",
        all_findings=[
            Finding(
                severity=Severity.HIGH,
                rule_id="LLMSEC-AST-002",
                issue="Outbound network call: requests.post()",
                file="modeling.py",
                line=12,
                cwe="CWE-829",
                owasp="LLM05",
            )
        ],
    )
    sarif_doc = generate_sarif(report)
    jsonschema.validate(instance=sarif_doc, schema=schema)
    assert sarif_doc["runs"][0]["tool"]["driver"]["name"] == "llm-sec"
    res = sarif_doc["runs"][0]["results"][0]
    assert res["level"] == "error"
    assert res["locations"][0]["physicalLocation"]["region"]["startLine"] == 12


def test_risk_scorer_and_verdict_thresholds():
    assert compute_model_risk([])["verdict"] == "APPROVE"
    assert compute_model_risk([], scan_status="repo_not_found")["verdict"] == "ERROR"
    assert compute_model_risk([], scan_status="auth_required")["verdict"] == "ERROR"
    assert compute_model_risk([], scan_status="invalid_target")["verdict"] == "ERROR"
    assert compute_model_risk([], scan_status="empty_repo")["verdict"] == "INCOMPLETE"
    assert compute_model_risk([], scan_status="all_files_skipped")["verdict"] == "INCOMPLETE"

    # Canonical band invariant: score_to_severity(score_finding(f)) == f["severity"]
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        s = score_finding({"severity": sev, "confidence": 0.8})
        assert score_to_severity(s) == sev

    crit = {"severity": "CRITICAL", "confidence": 1.0, "scope": "changed", "impact_categories": ["integrity_high"]}
    crit_score = score_finding(crit)
    assert crit_score >= 9.0
    verdict = compute_model_risk([{"finding": crit, "score": crit_score}])
    assert verdict["verdict"] == "CRITICAL_DENY"

    low = {"severity": "LOW", "confidence": 0.6}
    low_score = score_finding(low)
    assert 0.1 <= low_score <= 3.9
    assert compute_model_risk([{"finding": low, "score": low_score}])["verdict"] == "APPROVE"

    high_moderate = {"severity": "HIGH", "confidence": 0.75}
    high_score = score_finding(high_moderate)
    assert 7.0 <= high_score <= 8.9
    high_risk = compute_model_risk([{"finding": high_moderate, "score": high_score}])
    assert high_risk["by_severity"]["HIGH"] == 1
    assert high_risk["verdict"] == "DENY"


def test_compliance_prefix_and_exact_mapping():
    c1 = map_compliance({"rule_id": "LLMSEC-ART-002"})
    assert c1["owasp"] == "LLM05"
    assert c1["cwe"] == "CWE-502"
    assert c1["mitre"] == "AML.T0010"

    c2 = map_compliance({"rule_id": "PI-T3-001"})
    assert c2["owasp"] == "LLM01"
    assert c2["cwe"] == "CWE-74"
