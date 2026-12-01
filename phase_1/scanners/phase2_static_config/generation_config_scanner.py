"""
llm-sec — Generation Config Scanner (policy-as-code).

Validates generation_config.json against security policies (CWE-770 / LLM04).
"""

from __future__ import annotations

import logging

from phase_1.scanners.base_scanner import BaseScanner

logger = logging.getLogger(__name__)

GENERATION_POLICIES = [
    {
        "id": "GEN-001",
        "field": "max_new_tokens",
        "check": lambda c: c.get("max_new_tokens") is not None and float(c["max_new_tokens"]) <= 4096,
        "severity": "HIGH",
        "owasp": "LLM04",
        "cwe": "CWE-770",
        "issue": "max_new_tokens not set or too high — DoS risk (unbounded generation)",
    },
    {
        "id": "GEN-002",
        "field": "temperature",
        "check": lambda c: float(c.get("temperature", 1.0)) <= 1.5,
        "severity": "MEDIUM",
        "owasp": "LLM02",
        "cwe": "CWE-770",
        "issue": "temperature > 1.5 produces unpredictable, potentially unsafe outputs",
    },
    {
        "id": "GEN-003",
        "field": "repetition_penalty",
        "check": lambda c: float(c.get("repetition_penalty", 1.0)) > 1.0,
        "severity": "MEDIUM",
        "owasp": "LLM04",
        "cwe": "CWE-770",
        "issue": "No repetition penalty — adversarial inputs can trigger infinite loops",
    },
]


class GenerationConfigScanner(BaseScanner):
    """Policy-as-code validator for HuggingFace generation_config.json."""

    def scan(self, manifest) -> list[dict]:
        findings: list[dict] = []
        config = manifest.generation_config

        if config is None:
            findings.append(
                self._make_finding(
                    "MEDIUM",
                    "GEN-000",
                    "generation_config.json missing — using model defaults",
                    "generation_config.json",
                    owasp="LLM04",
                    cwe="CWE-770",
                )
            )
            return findings

        for policy in GENERATION_POLICIES:
            try:
                passed = bool(policy["check"](config))
            except (TypeError, ValueError) as exc:
                logger.warning("Invalid %s type in generation_config.json: %s", policy["field"], exc)
                passed = False

            if not passed:
                findings.append(
                    self._make_finding(
                        policy["severity"],
                        policy["id"],
                        policy["issue"],
                        "generation_config.json",
                        owasp=policy["owasp"],
                        cwe=policy["cwe"],
                        actual_value=str(config.get(policy["field"], "NOT SET")),
                    )
                )

        return findings
