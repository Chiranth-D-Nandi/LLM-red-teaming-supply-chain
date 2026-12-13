"""Tests for HuggingFaceIngestor (size caps, local dir, errors) and core.engine."""

from __future__ import annotations

import json
import os
import pickle
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from huggingface_hub.errors import GatedRepoError, RepositoryNotFoundError

from core.engine import run_full_assessment
from core.schemas import ScanReport
from phase_1.ingestion.huggingface_ingestor import HuggingFaceIngestor
from phase_1.run_scan import main as run_scan_main


class _BadPickle:
    def __reduce__(self):
        return (os.system, ("echo test",))


def test_local_dir_ingestor_size_caps_and_skip_logging(tmp_path: Path):
    (tmp_path / "config.json").write_text(json.dumps({"model_type": "llama"}), encoding="utf-8")
    (tmp_path / "huge.py").write_text("x = 1\n" * 500, encoding="utf-8")
    (tmp_path / "huge.pkl").write_bytes(b"0" * 5000)
    (tmp_path / "small.py").write_text("import os\nos.system('id')\n", encoding="utf-8")

    ingestor = HuggingFaceIngestor(max_text_bytes=200, max_pickle_bytes=1024)
    manifest = ingestor.build_manifest_from_dir(str(tmp_path))

    assert manifest.source_type == "local"
    assert "small.py" in manifest.python_files
    assert "huge.py" not in manifest.python_files
    skipped_names = {s["name"] for s in manifest.skipped_files}
    assert skipped_names == {"huge.py", "huge.pkl"}


def test_local_dir_missing_raises():
    with pytest.raises(FileNotFoundError):
        HuggingFaceIngestor().build_manifest_from_dir("nonexistent_dir_xyz_12345")


def test_hf_selective_fetcher_skips_oversized_blobs_and_logs_download_errors(tmp_path: Path):
    py_file = tmp_path / "modeling.py"
    py_file.write_text("def forward(x): return x\n", encoding="utf-8")

    tree = [
        SimpleNamespace(path="modeling.py", size=30),
        SimpleNamespace(path="model.safetensors", size=8_000_000_000),
        SimpleNamespace(path="pytorch_model.bin", size=5_000_000_000),
        SimpleNamespace(path="README.md", size=100),
    ]

    def fake_download(repo_id, filename, revision=None, token=None):
        if filename == "README.md":
            raise RuntimeError("404 transient")
        return str(py_file)

    mock_api = MagicMock()
    mock_api.list_repo_tree.return_value = tree

    with (
        patch("phase_1.ingestion.huggingface_ingestor.HfApi", return_value=mock_api),
        patch("phase_1.ingestion.huggingface_ingestor.hf_hub_download", side_effect=fake_download) as dl_mock,
    ):
        manifest = HuggingFaceIngestor(max_pickle_bytes=1024 * 1024).build_manifest("org/model")

    downloaded_names = {c.kwargs["filename"] for c in dl_mock.call_args_list}
    assert "model.safetensors" not in downloaded_names
    assert "pytorch_model.bin" not in downloaded_names
    assert "modeling.py" in downloaded_names

    readme_af = next(f for f in manifest.files if f.name == "README.md")
    assert readme_af.download_error is not None and "RuntimeError" in readme_af.download_error
    skipped_names = {s["name"] for s in manifest.skipped_files}
    assert "pytorch_model.bin" in skipped_names
    assert "model.safetensors" in skipped_names


def test_run_full_assessment_on_local_fixture_validates_scan_report(tmp_path: Path):
    (tmp_path / "bad.pkl").write_bytes(pickle.dumps(_BadPickle(), protocol=4))
    (tmp_path / "modeling.py").write_text("import os\nos.system('echo 1')\n", encoding="utf-8")
    (tmp_path / "generation_config.json").write_text(
        json.dumps({"max_new_tokens": 512, "temperature": 0.7, "repetition_penalty": 1.1}),
        encoding="utf-8",
    )

    rep_dict = run_full_assessment(str(tmp_path), run_attacks=False)
    validated = ScanReport(**rep_dict)
    assert validated.source_type == "local"
    assert validated.risk.verdict == "CRITICAL_DENY"
    assert any(f.rule_id == "LLMSEC-ART-002" for f in validated.all_findings)
    assert any(f.rule_id == "LLMSEC-AST-001" for f in validated.all_findings)


def test_run_scan_cli_entrypoint(tmp_path: Path, capsys):
    (tmp_path / "README.md").write_text("Intended use\nLimitations\nTraining data\nEvaluation\nEthical\n")
    (tmp_path / "LICENSE").write_text("MIT")
    assert run_scan_main([]) == 2
    assert run_scan_main([str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "Scanning" in out


def test_fail_closed_verdicts_for_invalid_not_found_gated_empty_and_skipped():
    # 1. Missing owner/repo format
    rep_invalid = run_full_assessment("pickle-bypass-jinja2-ssti", run_attacks=False)
    assert rep_invalid["scan_status"] == "invalid_target"
    assert rep_invalid["scan_error"]
    assert rep_invalid["risk"]["verdict"] == "ERROR"

    # 2. 404 RepositoryNotFoundError
    resp_404 = MagicMock(status_code=404)
    mock_api_404 = MagicMock()
    mock_api_404.list_repo_tree.side_effect = RepositoryNotFoundError("not found", response=resp_404)
    mock_api_404.model_info.side_effect = RepositoryNotFoundError("not found", response=resp_404)
    with patch("phase_1.ingestion.huggingface_ingestor.HfApi", return_value=mock_api_404):
        rep_404 = run_full_assessment("org/missing-repo", run_attacks=False)
    assert rep_404["scan_status"] == "repo_not_found"
    assert rep_404["risk"]["verdict"] == "ERROR"

    # 3. 401/403 GatedRepoError
    resp_401 = MagicMock(status_code=401)
    mock_api_gated = MagicMock()
    mock_api_gated.list_repo_tree.side_effect = GatedRepoError("gated", response=resp_401)
    mock_api_gated.model_info.side_effect = GatedRepoError("gated", response=resp_401)
    with patch("phase_1.ingestion.huggingface_ingestor.HfApi", return_value=mock_api_gated):
        rep_gated = run_full_assessment("org/gated-repo", run_attacks=False)
    assert rep_gated["scan_status"] == "auth_required"
    assert rep_gated["risk"]["verdict"] == "ERROR"

    # 4. Empty repo (0 listed files)
    mock_api_empty = MagicMock()
    mock_api_empty.list_repo_tree.return_value = []
    mock_api_empty.model_info.return_value = SimpleNamespace(siblings=[])
    with patch("phase_1.ingestion.huggingface_ingestor.HfApi", return_value=mock_api_empty):
        rep_empty = run_full_assessment("org/empty-repo", run_attacks=False)
    assert rep_empty["scan_status"] == "empty_repo"
    assert rep_empty["risk"]["verdict"] == "INCOMPLETE"

    # 5. All files skipped due to size cap
    mock_api_big = MagicMock()
    mock_api_big.list_repo_tree.return_value = [SimpleNamespace(path="huge.pkl", size=50_000_000)]
    with patch("phase_1.ingestion.huggingface_ingestor.HfApi", return_value=mock_api_big):
        rep_big = run_full_assessment("org/huge-repo", run_attacks=False, max_pickle_bytes=1024)
    assert rep_big["scan_status"] == "all_files_skipped"
    assert rep_big["risk"]["verdict"] == "INCOMPLETE"
