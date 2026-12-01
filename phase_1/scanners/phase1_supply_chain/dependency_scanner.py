"""
llm-sec — Dependency Scanner (OSV.dev API, CWE-937).

Parses requirements.txt and pyproject.toml ([project.dependencies] via stdlib
tomllib). Only exact/compatible pins (==, ~=) query OSV.dev single-version
lookups; unpinned specs and unbounded >= ranges are flagged as LLMSEC-DEP-001.
"""

from __future__ import annotations

import logging
import os
import re
import tomllib

import requests

from phase_1.scanners.base_scanner import BaseScanner

logger = logging.getLogger(__name__)


class DependencyScanner(BaseScanner):
    """Checks Python dependencies against OSV.dev vulnerability database."""

    OSV_URL = "https://api.osv.dev/v1/query"
    OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
    PINNED_OPS = {"==", "~="}

    def scan(self, manifest) -> list[dict]:
        findings: list[dict] = []
        raw_entries: list[tuple[str, str]] = []

        if manifest.requirements_lines:
            for line in manifest.requirements_lines:
                raw_entries.append(("requirements.txt", line))

        for af in getattr(manifest, "files", []) or []:
            if os.path.basename(af.name.replace("\\", "/")).lower() == "pyproject.toml" and af.content:
                for dep in self._parse_pyproject_deps(af.content, af.name):
                    raw_entries.append((af.name, dep))

        if not raw_entries:
            return findings

        pinned_deps: list[tuple[str, str, str, str]] = []
        for source_file, raw_line in raw_entries:
            name, version, op = self._parse_dep_full(raw_line)
            if not name:
                continue
            if not version or op not in self.PINNED_OPS:
                reason = (
                    f"Unbounded/range dependency ({name}{op}{version})"
                    if version and op
                    else f"Unpinned dependency: {name}"
                )
                findings.append(
                    self._make_finding(
                        "MEDIUM",
                        "LLMSEC-DEP-001",
                        reason,
                        source_file,
                        owasp="LLM05",
                        cwe="CWE-937",
                    )
                )
            else:
                pinned_deps.append((source_file, name, version, op))

        if not pinned_deps:
            return findings

        vuln_hits = self._query_osv_batch([(n, v, o) for _, n, v, o in pinned_deps])
        for (source_file, name, version, op), vulns in zip(pinned_deps, vuln_hits, strict=False):
            if not vulns:
                continue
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
                        f"{name}{op}{version} has {vid}: {summary[:100]}",
                        source_file,
                        owasp="LLM05",
                        cwe="CWE-937",
                        cve_id=vid,
                    )
                )

        return findings

    @staticmethod
    def _parse_pyproject_deps(content: str, filename: str = "pyproject.toml") -> list[str]:
        """Extract PEP 621 [project.dependencies] from pyproject.toml using tomllib."""
        try:
            data = tomllib.loads(content)
        except tomllib.TOMLDecodeError as exc:
            logger.warning("Malformed TOML in %s: %s", filename, exc)
            return []
        project = data.get("project")
        if not isinstance(project, dict):
            return []
        deps = project.get("dependencies")
        if not isinstance(deps, list):
            return []
        return [str(d).strip() for d in deps if isinstance(d, str) and d.strip()]

    def _parse_dep(self, line: str) -> tuple[str | None, str | None]:
        """Parse dependency line. Returns (name, version) or (name, None)."""
        name, version, _op = self._parse_dep_full(line)
        return name, version

    @staticmethod
    def _parse_dep_full(line: str) -> tuple[str | None, str | None, str | None]:
        """Parse PEP 508 dependency line into (name, version, operator).

        If multiple constraints exist (e.g. ``pkg>=1.0,==1.2.0``), prefers an
        exact/compatible ``==`` or ``~=`` specifier if present.
        """
        cleaned = line.split("#", 1)[0].split(";", 1)[0].strip()
        if not cleaned or cleaned.startswith(("-", "git+", "http://", "https://")):
            return None, None, None

        m_head = re.match(
            r"^([A-Za-z0-9_.\-]+)(?:\[[A-Za-z0-9_.,\-\s]+\])?(.*)$",
            cleaned,
        )
        if not m_head:
            return None, None, None

        name = m_head.group(1)
        rest = m_head.group(2).strip()
        if not rest:
            return name, None, None

        specs = re.findall(r"(==|~=|>=|<=|!=|>|<)\s*([A-Za-z0-9._\-]+)", rest)
        if not specs:
            return None, None, None

        for op, ver in specs:
            if op in ("==", "~="):
                return name, ver, op
        return name, specs[0][1], specs[0][0]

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
                return "HIGH"
        return "MEDIUM"
