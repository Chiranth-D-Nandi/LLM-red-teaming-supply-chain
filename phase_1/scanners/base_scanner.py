"""Base scanner class for all llm-sec scanners."""

from __future__ import annotations

from typing import Any

from core.schemas import Finding


class BaseScanner:
    """Base class providing validated Finding creation for all scanners."""

    def scan(self, manifest) -> list[dict[str, Any]]:
        raise NotImplementedError

    @staticmethod
    def _make_finding(
        severity: str,
        rule_id: str,
        issue: str,
        filename: str,
        **kwargs: Any,
    ) -> dict[str, Any]:
        """Create a Pydantic-validated, standardised finding dict."""
        known_fields = set(Finding.model_fields.keys())
        extra_meta = {k: v for k, v in kwargs.items() if k not in known_fields}
        model_kwargs = {k: v for k, v in kwargs.items() if k in known_fields}
        if extra_meta:
            existing_meta = model_kwargs.get("metadata") or {}
            model_kwargs["metadata"] = {**existing_meta, **extra_meta}

        finding = Finding(
            severity=severity,
            rule_id=rule_id,
            issue=issue,
            file=filename or "unknown",
            **model_kwargs,
        )
        dumped = finding.model_dump(mode="json", exclude_none=True)
        # Keep top-level metadata keys accessible for legacy callers if needed
        for k, v in extra_meta.items():
            dumped.setdefault(k, v)
        return dumped
