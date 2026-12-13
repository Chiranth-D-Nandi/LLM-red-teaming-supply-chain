"""Manifest dataclasses representing repository artifacts for static analysis."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class ArtifactFile:
    """Metadata and selectively fetched content for a single repository file."""

    name: str
    size: int
    file_type: str
    content: str | None = None
    content_bytes: bytes | None = None
    download_error: str | None = None
    skipped_oversized: bool = False


@dataclass
class ArtifactManifest:
    """Normalized representation of a HuggingFace or local model repository."""

    model_id: str
    files: list[ArtifactFile]

    config_json: dict | None = None
    generation_config: dict | None = None
    tokenizer_config: dict | None = None
    model_card_text: str | None = None
    requirements_lines: list[str] | None = None
    python_files: dict[str, str] = field(default_factory=dict)
    source_type: str = "huggingface"
    skipped_files: list[dict] = field(default_factory=list)
    scan_status: str = "completed"
    scan_error: str | None = None
