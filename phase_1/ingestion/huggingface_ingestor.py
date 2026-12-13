"""Selective HuggingFace and local directory artifact ingestor."""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path

from huggingface_hub import HfApi, hf_hub_download
from huggingface_hub.errors import (
    GatedRepoError,
    HfHubHTTPError,
    RepositoryNotFoundError,
)

from phase_1.ingestion.artifact_manifest import ArtifactFile, ArtifactManifest

logger = logging.getLogger(__name__)

TEXT_EXTENSIONS = (
    ".json",
    ".md",
    ".txt",
    ".py",
    ".yaml",
    ".yml",
    ".cfg",
    ".ini",
    ".toml",
    ".env",
)
PICKLE_EXTENSIONS = (".pkl", ".pickle", ".pt", ".pth", ".bin", ".ckpt")

DEFAULT_MAX_TEXT_BYTES = 2 * 1024 * 1024  # 2 MB
DEFAULT_MAX_PICKLE_BYTES = 25 * 1024 * 1024  # 25 MB
DEFAULT_MAX_TEXT_DOWNLOADS = 40
DEFAULT_MAX_PICKLE_DOWNLOADS = 10


class HuggingFaceIngestor:
    """Builds an ArtifactManifest from a HuggingFace repo or local directory with strict size caps."""

    def __init__(
        self,
        max_text_bytes: int = DEFAULT_MAX_TEXT_BYTES,
        max_pickle_bytes: int = DEFAULT_MAX_PICKLE_BYTES,
        max_text_downloads: int = DEFAULT_MAX_TEXT_DOWNLOADS,
        max_pickle_downloads: int = DEFAULT_MAX_PICKLE_DOWNLOADS,
        token: str | None = None,
    ):
        self.max_text_bytes = max_text_bytes
        self.max_pickle_bytes = max_pickle_bytes
        self.max_text_downloads = max_text_downloads
        self.max_pickle_downloads = max_pickle_downloads
        self.token = token

    @staticmethod
    def _entry_priority(entry: tuple[str, int]) -> tuple[int, int, str]:
        """Prioritize .py scripts, root configs, requirements, README, and .pkl/.pickle files first."""
        name, size = entry
        lower = name.lower()
        base = os.path.basename(lower)
        if lower.endswith(".py"):
            return (0, size, name)
        if base in (
            "requirements.txt",
            "config.json",
            "generation_config.json",
            "tokenizer_config.json",
            "readme.md",
        ) or base.startswith("license"):
            return (1, size, name)
        if lower.endswith((".pkl", ".pickle")):
            return (2, size, name)
        if lower.endswith(TEXT_EXTENSIONS):
            return (3, size, name)
        if lower.endswith(PICKLE_EXTENSIONS):
            return (4, size, name)
        return (5, size, name)

    def build_manifest(self, model_id: str, revision: str | None = None) -> ArtifactManifest:
        """Selectively inspect a HuggingFace repository or local path without downloading multi-GB blobs."""
        if os.path.isdir(model_id):
            return self.build_manifest_from_dir(model_id)
        if os.path.isfile(model_id):
            return self.build_manifest_from_file(model_id)

        cleaned_id = model_id.strip()
        parts = [p for p in cleaned_id.split("/") if p]
        if "/" not in cleaned_id or len(parts) != 2:
            return ArtifactManifest(
                model_id=model_id,
                files=[],
                source_type="huggingface",
                scan_status="invalid_target",
                scan_error=(
                    f"Invalid HuggingFace Model ID '{model_id}'. "
                    "Verify the ID uses 'owner/repo' format (e.g. 'Qwen/Qwen2.5-0.5B-Instruct')."
                ),
            )

        api = HfApi(token=self.token)
        try:
            raw_entries = self._list_repo_entries(api, cleaned_id, revision=revision)
        except GatedRepoError as exc:
            return ArtifactManifest(
                model_id=cleaned_id,
                files=[],
                source_type="huggingface",
                scan_status="auth_required",
                scan_error=(
                    f"Repository '{cleaned_id}' is gated or requires authentication ({exc}). "
                    "Set HF_TOKEN with approved access to scan this model."
                ),
            )
        except RepositoryNotFoundError:
            return ArtifactManifest(
                model_id=cleaned_id,
                files=[],
                source_type="huggingface",
                scan_status="repo_not_found",
                scan_error=(
                    f"HuggingFace repository '{cleaned_id}' was not found (404). "
                    "Verify the 'owner/repo' spelling, repository visibility, or set HF_TOKEN for private models."
                ),
            )
        except HfHubHTTPError as exc:
            status_code = getattr(getattr(exc, "response", None), "status_code", None)
            if status_code in (401, 403):
                return ArtifactManifest(
                    model_id=cleaned_id,
                    files=[],
                    source_type="huggingface",
                    scan_status="auth_required",
                    scan_error=(
                        f"Authentication required or access denied for '{cleaned_id}' (HTTP {status_code}). "
                        "Set HF_TOKEN or verify repository permissions."
                    ),
                )
            if status_code == 404:
                return ArtifactManifest(
                    model_id=cleaned_id,
                    files=[],
                    source_type="huggingface",
                    scan_status="repo_not_found",
                    scan_error=(
                        f"HuggingFace repository '{cleaned_id}' was not found (HTTP 404). "
                        "Verify the 'owner/repo' spelling and visibility."
                    ),
                )
            return ArtifactManifest(
                model_id=cleaned_id,
                files=[],
                source_type="huggingface",
                scan_status="fetch_error",
                scan_error=f"HuggingFace Hub HTTP error for '{cleaned_id}': {exc}",
            )
        except Exception as exc:
            return ArtifactManifest(
                model_id=cleaned_id,
                files=[],
                source_type="huggingface",
                scan_status="fetch_error",
                scan_error=f"Failed to query HuggingFace Hub for '{cleaned_id}': {type(exc).__name__}: {exc}",
            )

        if not raw_entries:
            return ArtifactManifest(
                model_id=cleaned_id,
                files=[],
                source_type="huggingface",
                scan_status="empty_repo",
                scan_error=f"Repository '{cleaned_id}' listed 0 files.",
            )

        entries = sorted(raw_entries, key=self._entry_priority)

        artifact_files: list[ArtifactFile] = []
        skipped_files: list[dict] = []
        text_dl_count = 0
        pickle_dl_count = 0

        for filename, size in entries:
            ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
            af = ArtifactFile(name=filename, size=size, file_type=ext)
            lower_name = filename.lower()
            is_license = os.path.basename(filename).upper().startswith("LICENSE")

            if lower_name.endswith(TEXT_EXTENSIONS) or is_license:
                if size > self.max_text_bytes:
                    msg = f"Skipped oversized text file ({size} > {self.max_text_bytes} bytes)"
                    af.skipped_oversized = True
                    af.download_error = msg
                    skipped_files.append({"name": filename, "size": size, "reason": msg})
                elif text_dl_count >= self.max_text_downloads:
                    msg = f"Skipped text file: exceeded per-repo selective fetch cap ({self.max_text_downloads})"
                    af.download_error = msg
                    skipped_files.append({"name": filename, "size": size, "reason": msg})
                else:
                    text_dl_count += 1
                    try:
                        path = hf_hub_download(
                            repo_id=model_id,
                            filename=filename,
                            revision=revision,
                            token=self.token,
                        )
                        actual_size = os.path.getsize(path)
                        af.size = size or actual_size
                        if actual_size > self.max_text_bytes:
                            msg = f"Skipped oversized text file ({actual_size} > {self.max_text_bytes} bytes)"
                            af.skipped_oversized = True
                            af.download_error = msg
                            skipped_files.append({"name": filename, "size": actual_size, "reason": msg})
                        else:
                            with open(path, encoding="utf-8", errors="ignore") as f:
                                af.content = f.read()
                    except Exception as exc:
                        af.download_error = f"{type(exc).__name__}: {exc}"
                        logger.warning("Failed downloading %s from %s: %s", filename, model_id, exc)

            elif lower_name.endswith(PICKLE_EXTENSIONS):
                if size > self.max_pickle_bytes:
                    msg = f"Skipped oversized binary/pickle file ({size} > {self.max_pickle_bytes} bytes)"
                    af.skipped_oversized = True
                    af.download_error = msg
                    skipped_files.append({"name": filename, "size": size, "reason": msg})
                elif size == 0 and lower_name.endswith((".bin", ".pt", ".pth", ".ckpt")):
                    msg = "Skipped binary checkpoint with unknown size metadata"
                    af.skipped_oversized = True
                    af.download_error = msg
                    skipped_files.append({"name": filename, "size": size, "reason": msg})
                elif pickle_dl_count >= self.max_pickle_downloads:
                    msg = f"Skipped binary/pickle file: exceeded per-repo selective fetch cap ({self.max_pickle_downloads})"
                    af.download_error = msg
                    skipped_files.append({"name": filename, "size": size, "reason": msg})
                else:
                    pickle_dl_count += 1
                    try:
                        path = hf_hub_download(
                            repo_id=model_id,
                            filename=filename,
                            revision=revision,
                            token=self.token,
                        )
                        actual_size = os.path.getsize(path)
                        af.size = size or actual_size
                        if actual_size > self.max_pickle_bytes:
                            msg = f"Skipped oversized binary/pickle file ({actual_size} > {self.max_pickle_bytes} bytes)"
                            af.skipped_oversized = True
                            af.download_error = msg
                            skipped_files.append({"name": filename, "size": actual_size, "reason": msg})
                        else:
                            with open(path, "rb") as f:
                                af.content_bytes = f.read()
                    except Exception as exc:
                        af.download_error = f"{type(exc).__name__}: {exc}"
                        logger.warning("Failed downloading %s from %s: %s", filename, model_id, exc)

            else:
                if size > self.max_pickle_bytes:
                    skipped_files.append({
                        "name": filename,
                        "size": size,
                        "reason": "Metadata-only non-script artifact (weights/media)",
                    })

            artifact_files.append(af)

        return self._finalize_manifest(
            model_id=model_id,
            artifact_files=artifact_files,
            skipped_files=skipped_files,
            source_type="huggingface",
        )

    def build_manifest_from_file(self, local_file: str) -> ArtifactManifest:
        """Build an ArtifactManifest from a single local file."""
        path = Path(local_file).resolve()
        if not path.is_file():
            raise FileNotFoundError(f"Local file not found: {local_file}")

        size = path.stat().st_size
        ext = path.suffix.lstrip(".").lower()
        af = ArtifactFile(name=path.name, size=size, file_type=ext)
        skipped_files: list[dict] = []
        lower_name = path.name.lower()
        is_license = path.name.upper().startswith("LICENSE")

        if lower_name.endswith(TEXT_EXTENSIONS) or is_license:
            if size > self.max_text_bytes:
                msg = f"Skipped oversized text file ({size} > {self.max_text_bytes} bytes)"
                af.skipped_oversized = True
                af.download_error = msg
                skipped_files.append({"name": path.name, "size": size, "reason": msg})
            else:
                af.content = path.read_text(encoding="utf-8", errors="ignore")
        elif lower_name.endswith(PICKLE_EXTENSIONS):
            if size > self.max_pickle_bytes:
                msg = f"Skipped oversized binary/pickle file ({size} > {self.max_pickle_bytes} bytes)"
                af.skipped_oversized = True
                af.download_error = msg
                skipped_files.append({"name": path.name, "size": size, "reason": msg})
            else:
                af.content_bytes = path.read_bytes()

        return self._finalize_manifest(
            model_id=str(path),
            artifact_files=[af],
            skipped_files=skipped_files,
            source_type="local",
        )

    def build_manifest_from_dir(self, local_dir: str) -> ArtifactManifest:
        """Build an ArtifactManifest from a local directory using the same size caps."""
        root = Path(local_dir).resolve()
        if not root.is_dir():
            raise FileNotFoundError(f"Local model directory not found: {local_dir}")

        artifact_files: list[ArtifactFile] = []
        skipped_files: list[dict] = []

        for path in sorted(root.rglob("*")):
            if not path.is_file():
                continue
            rel_name = path.relative_to(root).as_posix()
            if rel_name.startswith(".git/") or "/__pycache__/" in f"/{rel_name}/":
                continue

            size = path.stat().st_size
            ext = path.suffix.lstrip(".").lower()
            af = ArtifactFile(name=rel_name, size=size, file_type=ext)
            lower_name = rel_name.lower()
            is_license = path.name.upper().startswith("LICENSE")

            if lower_name.endswith(TEXT_EXTENSIONS) or is_license:
                if size > self.max_text_bytes:
                    msg = f"Skipped oversized text file ({size} > {self.max_text_bytes} bytes)"
                    af.skipped_oversized = True
                    af.download_error = msg
                    skipped_files.append({"name": rel_name, "size": size, "reason": msg})
                else:
                    try:
                        af.content = path.read_text(encoding="utf-8", errors="ignore")
                    except OSError as exc:
                        af.download_error = f"{type(exc).__name__}: {exc}"

            elif lower_name.endswith(PICKLE_EXTENSIONS):
                if size > self.max_pickle_bytes:
                    msg = f"Skipped oversized binary/pickle file ({size} > {self.max_pickle_bytes} bytes)"
                    af.skipped_oversized = True
                    af.download_error = msg
                    skipped_files.append({"name": rel_name, "size": size, "reason": msg})
                else:
                    try:
                        af.content_bytes = path.read_bytes()
                    except OSError as exc:
                        af.download_error = f"{type(exc).__name__}: {exc}"

            artifact_files.append(af)

        return self._finalize_manifest(
            model_id=str(root),
            artifact_files=artifact_files,
            skipped_files=skipped_files,
            source_type="local",
        )

    def _list_repo_entries(
        self, api: HfApi, model_id: str, revision: str | None = None
    ) -> list[tuple[str, int]]:
        """Return [(filename, size_bytes)] using list_repo_tree with model_info fallback."""
        entries: list[tuple[str, int]] = []
        try:
            for item in api.list_repo_tree(model_id, recursive=True, revision=revision):
                path = getattr(item, "path", None) or getattr(item, "rfilename", None)
                size = getattr(item, "size", None)
                if path and size is not None:
                    entries.append((path, int(size)))
            if entries:
                return entries
        except Exception as exc:
            logger.debug("list_repo_tree failed for %s (%s), trying model_info", model_id, exc)

        info = api.model_info(model_id, revision=revision, files_metadata=True)
        for sib in getattr(info, "siblings", []) or []:
            entries.append((sib.rfilename, int(getattr(sib, "size", 0) or 0)))
        return entries

    def _finalize_manifest(
        self,
        model_id: str,
        artifact_files: list[ArtifactFile],
        skipped_files: list[dict],
        source_type: str,
    ) -> ArtifactManifest:
        scan_status = "completed"
        scan_error: str | None = None

        if not artifact_files:
            scan_status = "empty_repo"
            scan_error = f"Target '{model_id}' contains 0 files."
        else:
            any_fetched = any(
                f.content is not None or f.content_bytes is not None for f in artifact_files
            )
            if not any_fetched and any(f.skipped_oversized for f in artifact_files):
                scan_status = "all_files_skipped"
                scan_error = (
                    f"All {len(artifact_files)} file(s) in '{model_id}' exceeded size/fetch caps "
                    "and were skipped; no artifact content could be inspected."
                )

        manifest = ArtifactManifest(
            model_id=model_id,
            files=artifact_files,
            source_type=source_type,
            skipped_files=skipped_files,
            scan_status=scan_status,
            scan_error=scan_error,
        )
        manifest.config_json = self._parse_json(manifest, "config.json")
        manifest.generation_config = self._parse_json(manifest, "generation_config.json")
        manifest.tokenizer_config = self._parse_json(manifest, "tokenizer_config.json")
        manifest.model_card_text = self._get_content(manifest, "README.md")

        req = self._get_content(manifest, "requirements.txt")
        if req:
            manifest.requirements_lines = [
                line.strip()
                for line in req.splitlines()
                if line.strip() and not line.strip().startswith("#")
            ]

        manifest.python_files = {
            f.name: f.content
            for f in artifact_files
            if f.name.endswith(".py") and f.content is not None
        }
        return manifest

    def _parse_json(self, manifest: ArtifactManifest, filename: str) -> dict | None:
        content = self._get_content(manifest, filename)
        if not content:
            return None
        try:
            parsed = json.loads(content)
            return parsed if isinstance(parsed, dict) else None
        except json.JSONDecodeError as exc:
            logger.warning("Malformed JSON in %s: %s", filename, exc)
            return None

    def _get_content(self, manifest: ArtifactManifest, filename: str) -> str | None:
        for f in manifest.files:
            if (f.name == filename or f.name.endswith("/" + filename)) and f.content is not None:
                return f.content
        return None
