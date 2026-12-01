"""
llm-sec — Dependency Scanner (OSV.dev API, CWE-937).

Parses requirements.txt (supporting extras, environment markers, comments, and
version operators) and queries OSV.dev using querybatch + detailed lookup.
"""

from __future__ import annotations

import logging
import re

import requests

from phase_1.scanners.base_scanner import BaseScanner

logger = logging.getLogger(__name__)


class DependencyScanner(BaseScanner):
    """Checks Python dependencies against OSV.dev vulnerability database."""

    OSV_URL = "https://api.osv.dev/v1/query"
    OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"

    def scan(self, manifest) -> list[dict]:
        findings: list[dict] = []

        if not manifest.requirements_lines:
            return findings

        parsed_deps: list[tuple[str, str | None, str | None]] = []
        for raw_line in manifest.requirements_lines:
            name, version, op = self._parse_dep_full(raw_line)
            if not name:
                continue
            if not version:
                findings.append(
                    self._make_finding(
                        "MEDIUM",
                        "LLMSEC-DEP-001",
                        f"Unpinned dependency: {name}",
                        "requirements.txt",
                        owasp="LLM05",
                        cwe="CWE-937",
                    )
                )
            else:
                parsed_deps.append((name, version, op))

        if not parsed_deps:
            return findings

        vuln_hits = self._query_osv_batch(parsed_deps)
        for (name, version, op), vulns in zip(parsed_deps, vuln_hits, strict=False):
            if not vulns:
                continue
            # Fetch full advisory details for packages with batch hits
            detailed = self._query_osv(name, version) or vulns
            seen_ids = set()
            for v in detailed:
                vid = v.get("id")
                if not vid or vid in seen_ids:
                    continue
                seen_ids.add(vid)
                summary = v.get("summary") or v.get("details") or ""
                findings.append(
                    self._make_finding(
                        self._osv_severity(v),
                        "LLMSEC-DEP-002",
                        f"{name}{op or '=='}{version} has {vid}: {summary[:100]}",
                        "requirements.txt",
                        owasp="LLM05",
                        cwe="CWE-937",
                        cve_id=vid,
                    )
                )

        return findings

    def _parse_dep(self, line: str) -> tuple[str | None, str | None]:
        """Parse dependency line. Returns (name, version) or (name, None)."""
        name, version, _op = self._parse_dep_full(line)
        return name, version

    @staticmethod
    def _parse_dep_full(line: str) -> tuple[str | None, str | None, str | None]:
        """Parse PEP 508-like dependency line into (name, version, operator)."""
        cleaned = line.split("#", 1)[0].split(";", 1)[0].strip()
        if not cleaned or cleaned.startswith(("-", "git+", "http://", "https://")):
            return None, None, None

        # Match package name with optional [extras] and optional version specifier
        m = re.match(
            r"^([A-Za-z0-9_.\-]+)(?:\[[A-Za-z0-9_.,\-\s]+\])?\s*(==|~=|>=|<=|!=|>|<)\s*([A-Za-z0-9._\-]+)",
            cleaned,
        )
        if m:
            return m.group(1), m.group(3), m.group(2)

        m = re.match(r"^([A-Za-z0-9_.\-]+)(?:\[[A-Za-z0-9_.,\-\s]+\])?$", cleaned)
        if m:
            return m.group(1), None, None

        return None, None, None

    def _query_osv_batch(
        self, deps: list[tuple[str, str | None, str | None]]
    ) -> list[list[dict]]:
        """Query OSV.dev querybatch endpoint in chunks of 100."""
        all_results: list[list[dict]] = []
        for idx in range(0, len(deps), 100):
            chunk = deps[idx : idx + 100]
            queries = [
                {"package": {"name": name, "ecosystem": "PyPI"}, "version": version}
                for name, version, _ in chunk
            ]
            try:
                r = requests.post(self.OSV_BATCH_URL, json={"queries": queries}, timeout=15)
                if r.ok:
                    batch_res = r.json().get("results", [])
                    for i in range(len(chunk)):
                        item = batch_res[i] if i < len(batch_res) else {}
                        all_results.append(item.get("vulns", []))
                else:
                    logger.warning("OSV querybatch HTTP %s", r.status_code)
                    all_results.extend([[] for _ in chunk])
            except requests.RequestException as exc:
                logger.warning("OSV querybatch failed: %s", exc)
                all_results.extend([[] for _ in chunk])
        return all_results

    def _query_osv(self, package: str, version: str) -> list[dict]:
        """Query OSV.dev for detailed vulnerabilities on a single package@version."""
        try:
            r = requests.post(
                self.OSV_URL,
                json={
                    "package": {"name": package, "ecosystem": "PyPI"},
                    "version": version,
                },
                timeout=10,
            )
            if r.ok:
                return r.json().get("vulns", [])
            logger.warning("OSV query HTTP %s for %s==%s", r.status_code, package, version)
            return []
        except requests.RequestException as exc:
            logger.warning("OSV query failed for %s==%s: %s", package, version, exc)
            return []

    @staticmethod
    def _osv_severity(vuln: dict) -> str:
        """Map OSV severity metadata to llm-sec severity levels."""
        severity = str(vuln.get("database_specific", {}).get("severity", "")).upper()
        mapped = {
            "CRITICAL": "CRITICAL",
            "HIGH": "HIGH",
            "MODERATE": "MEDIUM",
            "MEDIUM": "MEDIUM",
            "LOW": "LOW",
        }.get(severity)
        if mapped:
            return mapped

        for sev_entry in vuln.get("severity", []) or []:
            score_str = str(sev_entry.get("score", ""))
            if score_str.startswith("CVSS:"):
                # Fall back conservatively when only vector string is given
                return "HIGH"
        return "MEDIUM"
