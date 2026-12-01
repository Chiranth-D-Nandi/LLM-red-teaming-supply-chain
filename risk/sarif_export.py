"""
llm-sec — SARIF 2.1.0 Export.

Generates schema-valid SARIF 2.1.0 JSON output compatible with GitHub Security,
Azure DevOps, and GitLab.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from core.schemas import ScanReport

from .compliance import map_compliance

SARIF_SCHEMA_URL = "https://json.schemastore.org/sarif-2.1.0.json"


def generate_sarif(assessment_result: ScanReport | dict[str, Any]) -> dict[str, Any]:
    """Generate SARIF 2.1.0 format output from a ScanReport or legacy assessment dict."""
    if isinstance(assessment_result, ScanReport):
        data = assessment_result.to_legacy_dict()
    else:
        data = assessment_result

    findings = data.get("all_findings", [])

    rules_seen: dict[str, dict[str, Any]] = {}
    for f in findings:
        rid = str(f.get("rule_id") or "LLMSEC-UNKNOWN")
        if rid not in rules_seen:
            compliance = map_compliance(f)
            tags = [
                t
                for t in [
                    compliance.get("owasp"),
                    compliance.get("mitre"),
                    compliance.get("cwe"),
                ]
                if t
            ]
            issue_text = str(f.get("issue") or rid)
            rules_seen[rid] = {
                "id": rid,
                "name": rid.replace("-", "_"),
                "shortDescription": {"text": issue_text[:120]},
                "fullDescription": {"text": issue_text},
                "properties": {"tags": tags},
            }

    sarif_results = []
    for f in findings:
        level = {
            "CRITICAL": "error",
            "HIGH": "error",
            "MEDIUM": "warning",
            "LOW": "note",
            "INFO": "none",
        }.get(str(f.get("severity", "INFO")).upper(), "note")

        uri = str(f.get("file") or "unknown").lstrip("/")
        physical_loc: dict[str, Any] = {
            "artifactLocation": {"uri": uri, "uriBaseId": "%SRCROOT%"},
        }
        line_no = f.get("line")
        if isinstance(line_no, int) and line_no >= 1:
            physical_loc["region"] = {"startLine": line_no}

        sarif_results.append(
            {
                "ruleId": str(f.get("rule_id") or "LLMSEC-UNKNOWN"),
                "level": level,
                "message": {"text": str(f.get("issue") or "Security finding detected")},
                "locations": [{"physicalLocation": physical_loc}],
            }
        )

    now = datetime.now(UTC).isoformat()

    return {
        "$schema": SARIF_SCHEMA_URL,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "llm-sec",
                        "version": "2.0.0",
                        "semanticVersion": "2.0.0",
                        "rules": list(rules_seen.values()),
                    }
                },
                "results": sarif_results,
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "startTimeUtc": now,
                        "endTimeUtc": now,
                    }
                ],
            }
        ],
    }
