"""Pydantic v2 schemas for llm-sec findings, artifacts, and scan reports."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator


class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class CWE(BaseModel):
    id: str = Field(..., pattern=r"^CWE-\d+$")
    name: str | None = None


class FileLocation(BaseModel):
    file: str = Field(..., min_length=1)
    line: int | None = Field(default=None, ge=1)
    end_line: int | None = Field(default=None, ge=1)


class Finding(BaseModel):
    severity: Severity
    rule_id: str = Field(..., min_length=1)
    issue: str = Field(..., min_length=1)
    file: str = Field(..., min_length=1)
    line: int | None = Field(default=None, ge=1)
    cwe: str | None = None
    owasp: str | None = None
    mitre: str | None = None
    payload: str | None = None
    response: str | None = None
    actual_value: str | None = None
    cve_id: str | None = None
    evidence_hash: str | None = None
    attack_vector: str = "network_unauthenticated"
    complexity: str = "low"
    impact_categories: list[str] = Field(default_factory=lambda: ["integrity_medium"])
    confidence: float = Field(default=0.8, ge=0.0, le=1.0)
    scope: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("severity", mode="before")
    @classmethod
    def _normalize_severity(cls, v: Any) -> str:
        if isinstance(v, Severity):
            return v.value
        val = str(v).upper().strip()
        if val not in Severity._value2member_map_:
            return Severity.INFO.value
        return val

    def to_location(self) -> FileLocation:
        return FileLocation(file=self.file, line=self.line)

    def to_cwe(self) -> CWE | None:
        if self.cwe and self.cwe.startswith("CWE-") and self.cwe[4:].isdigit():
            return CWE(id=self.cwe)
        return None


class SkippedArtifact(BaseModel):
    name: str
    size: int = 0
    reason: str


class RiskSummary(BaseModel):
    score: float = Field(default=0.0, ge=0.0, le=10.0)
    verdict: str = "INSUFFICIENT_DATA"
    reason: str = ""
    worst_finding: float = 0.0
    density: float = 0.0
    chain_boost: float = 0.0
    by_severity: dict[str, int] = Field(
        default_factory=lambda: {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    )
    total_findings: int = 0


class ScanReport(BaseModel):
    model_id: str
    source_type: str = "huggingface"  # "huggingface" or "local"
    timestamp: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())
    phase1_findings: list[Finding] = Field(default_factory=list)
    phase2_findings: list[Finding] = Field(default_factory=list)
    attack_findings: list[Finding] = Field(default_factory=list)
    attack_chains: list[dict[str, Any]] = Field(default_factory=list)
    robustness_tier: int = 0
    all_findings: list[Finding] = Field(default_factory=list)
    scored_findings: list[dict[str, Any]] = Field(default_factory=list)
    risk: RiskSummary = Field(default_factory=RiskSummary)
    threat_profile: dict[str, Any] | None = None
    phase_scores: dict[str, float] = Field(default_factory=dict)
    skipped_files: list[SkippedArtifact] = Field(default_factory=list)
    total_repo_files: int = 0
    scan_status: Literal[
        "completed",
        "repo_not_found",
        "auth_required",
        "invalid_target",
        "empty_repo",
        "all_files_skipped",
        "fetch_error",
    ] = "completed"
    scan_error: str | None = None
    attack_results_raw: dict[str, Any] = Field(default_factory=dict)

    def to_legacy_dict(self) -> dict[str, Any]:
        """Serialize to dict with string enum values for UI/SARIF compatibility."""
        return self.model_dump(mode="json")
