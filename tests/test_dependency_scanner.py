"""Tests for DependencyScanner (PEP 508 parsing, mocked + live OSV.dev lookups)."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

from phase_1.ingestion.artifact_manifest import ArtifactFile, ArtifactManifest
from phase_1.scanners.phase1_supply_chain.dependency_scanner import DependencyScanner


def test_parse_dep_full_handles_extras_markers_and_comments():
    scanner = DependencyScanner()
    assert scanner._parse_dep_full("requests==2.31.0 # http") == ("requests", "2.31.0", "==")
    assert scanner._parse_dep_full("huggingface-hub[cli]>=0.22.0; python_version>='3.10'") == (
        "huggingface-hub",
        "0.22.0",
        ">=",
    )
    assert scanner._parse_dep_full("torch==2.6.0+cu124") == ("torch", "2.6.0", "==")
    assert scanner._parse_dep_full("numpy") == ("numpy", None, None)
    assert scanner._parse_dep_full("-r base.txt") == (None, None, None)
    assert scanner._parse_dep_full("git+https://github.com/org/repo.git") == (None, None, None)


def test_flags_unpinned_and_unbounded_range_without_querying_osv():
    m = ArtifactManifest(
        model_id="t/dep",
        files=[],
        requirements_lines=["numpy", "torch>=2.2.0"],
    )
    with patch("requests.post") as post_mock:
        findings = DependencyScanner().scan(m)
    post_mock.assert_not_called()
    assert len(findings) == 2
    assert all(f["rule_id"] == "LLMSEC-DEP-001" for f in findings)
    assert all(f["severity"] == "MEDIUM" for f in findings)


def test_parses_pyproject_toml_dependencies_via_tomllib():
    pyproject_toml = (
        '[project]\nname = "demo"\nversion = "0.1.0"\n'
        'dependencies = ["requests==2.19.0", "torch>=2.2.0"]\n'
    )
    m = ArtifactManifest(
        model_id="t/pyproject",
        files=[ArtifactFile(name="pyproject.toml", size=len(pyproject_toml), file_type="toml", content=pyproject_toml)],
    )
    batch_resp = MagicMock(ok=True)
    batch_resp.json.return_value = {"results": [{"vulns": [{"id": "GHSA-9999"}]}]}
    detail_resp = MagicMock(ok=True)
    detail_resp.json.return_value = {
        "vulns": [{"id": "GHSA-9999", "summary": "Test advisory", "database_specific": {"severity": "HIGH"}}]
    }
    with patch("requests.post", side_effect=[batch_resp, detail_resp]) as post_mock:
        findings = DependencyScanner().scan(m)

    assert post_mock.call_count == 2
    rule_ids = [f["rule_id"] for f in findings]
    assert "LLMSEC-DEP-001" in rule_ids
    assert "LLMSEC-DEP-002" in rule_ids
    assert all(f["file"] == "pyproject.toml" for f in findings)


def test_mocked_osv_batch_and_detail_parsing():
    scanner = DependencyScanner()
    batch_resp = MagicMock(ok=True)
    batch_resp.json.return_value = {"results": [{"vulns": [{"id": "GHSA-1234"}]}, {"vulns": []}]}

    detail_resp = MagicMock(ok=True)
    detail_resp.json.return_value = {
        "vulns": [
            {
                "id": "GHSA-1234",
                "summary": "Critical RCE in demo package",
                "database_specific": {"severity": "CRITICAL"},
            },
            {
                "id": "PYSEC-999",
                "summary": "Moderate issue",
                "database_specific": {"severity": "MODERATE"},
            },
        ]
    }

    m = ArtifactManifest(
        model_id="t/dep",
        files=[],
        requirements_lines=["vuln-pkg==0.1.0", "clean-pkg==2.0.0"],
    )
    with patch("requests.post", side_effect=[batch_resp, detail_resp]):
        findings = scanner.scan(m)

    assert len(findings) == 2
    assert findings[0]["severity"] == "CRITICAL"
    assert findings[0]["cve_id"] == "GHSA-1234"
    assert findings[1]["severity"] == "MEDIUM"


def test_handles_osv_network_error_gracefully():
    import requests

    m = ArtifactManifest(model_id="t/dep", files=[], requirements_lines=["requests==2.31.0"])
    with patch("requests.post", side_effect=requests.Timeout("timed out")):
        findings = DependencyScanner().scan(m)
    assert findings == []


def test_live_osv_dev_lookup_vulnerable_vs_clean():
    m = ArtifactManifest(
        model_id="t/live-osv",
        files=[],
        requirements_lines=["requests==2.19.0", "pytest==9.2.0"],
    )
    findings = DependencyScanner().scan(m)
    req_findings = [f for f in findings if "requests==2.19.0" in f["issue"]]
    pytest_findings = [f for f in findings if "pytest==9.2.0" in f["issue"]]
    assert len(req_findings) >= 1
    assert all(f["rule_id"] == "LLMSEC-DEP-002" for f in req_findings)
    assert pytest_findings == []
