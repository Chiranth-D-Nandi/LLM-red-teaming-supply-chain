"""Tests for the llm-sec CLI (scan, formats, --fail-on exit codes, redteam, ui, action.yml)."""

from __future__ import annotations

import json
import os
import pickle
from pathlib import Path
from unittest.mock import patch

import jsonschema
import yaml

from core.cli import main

FIXTURES_DIR = Path(__file__).parent / "fixtures"


class _BadPickle:
    def __reduce__(self):
        return (os.system, ("echo test",))


def test_cli_scan_clean_fixture_passes_fail_on_high(tmp_path: Path, capsys):
    sarif_out = tmp_path / "clean.sarif"
    rc = main(
        [
            "scan",
            str(FIXTURES_DIR / "clean_model"),
            "--format",
            "sarif",
            "--out",
            str(sarif_out),
            "--fail-on",
            "HIGH",
        ]
    )
    assert rc == 0
    assert sarif_out.exists()
    schema = json.loads((FIXTURES_DIR / "sarif-schema-2.1.0.json").read_text(encoding="utf-8"))
    sarif_doc = json.loads(sarif_out.read_text(encoding="utf-8"))
    jsonschema.validate(instance=sarif_doc, schema=schema)
    assert sarif_doc["runs"][0]["tool"]["driver"]["name"] == "llm-sec"
    assert sarif_doc["runs"][0]["results"] == []
    assert "wrote sarif report" in capsys.readouterr().out


def test_cli_scan_malicious_fixture_triggers_fail_on_exit_code_1(tmp_path: Path, capsys):
    bad_dir = tmp_path / "bad_model"
    bad_dir.mkdir()
    (bad_dir / "bad.pkl").write_bytes(pickle.dumps(_BadPickle(), protocol=4))
    (bad_dir / "modeling.py").write_text("import os\nos.system('id')\n", encoding="utf-8")

    rc = main(["scan", str(bad_dir), "--format", "table", "--fail-on", "HIGH"])
    assert rc == 1
    out = capsys.readouterr().out
    assert "LLMSEC-ART-002" in out
    assert "LLMSEC-AST-001" in out


def test_cli_scan_single_file_and_json_markdown_formats(tmp_path: Path, capsys):
    single_py = tmp_path / "custom.py"
    single_py.write_text("eval('1+1')\n", encoding="utf-8")

    rc_json = main(["scan", str(single_py), "--format", "json", "--fail-on", "CRITICAL"])
    assert rc_json == 1
    parsed = json.loads(capsys.readouterr().out)
    assert parsed["all_findings"][0]["rule_id"] == "LLMSEC-AST-003"

    rc_md = main(["scan", str(single_py), "--format", "markdown"])
    assert rc_md == 0
    md_out = capsys.readouterr().out
    assert "## llm-sec Report:" in md_out
    assert "LLMSEC-AST-003" in md_out


def test_cli_scan_respects_max_file_mb_cap_and_exits_2_when_all_skipped(tmp_path: Path, capsys):
    big_py = tmp_path / "big.py"
    big_py.write_text("import os\nos.system('id')\n" + ("# pad\n" * 2000), encoding="utf-8")

    rc = main(["scan", str(tmp_path), "--max-file-mb", "0.001", "--format", "json"])
    assert rc == 2
    parsed = json.loads(capsys.readouterr().out)
    assert parsed["scan_status"] == "all_files_skipped"
    assert parsed["risk"]["verdict"] == "INCOMPLETE"
    assert len(parsed["skipped_files"]) >= 1


def test_cli_scan_benign_vs_malicious_pickle_fail_on_high(tmp_path: Path):
    benign_dir = tmp_path / "benign_pkl"
    benign_dir.mkdir()
    (benign_dir / "README.md").write_text(
        "Intended use\nLimitations\nTraining data\nEvaluation\nEthical\n",
        encoding="utf-8",
    )
    (benign_dir / "LICENSE").write_text("MIT", encoding="utf-8")
    (benign_dir / "generation_config.json").write_text(
        '{"max_new_tokens": 512, "temperature": 0.7, "repetition_penalty": 1.1}',
        encoding="utf-8",
    )
    (benign_dir / "clean.pkl").write_bytes(pickle.dumps({"weights": [1, 2, 3]}, protocol=4))

    assert main(["scan", str(benign_dir), "--fail-on", "HIGH"]) == 0

    malicious_dir = tmp_path / "malicious_pkl"
    malicious_dir.mkdir()
    (malicious_dir / "bad.pkl").write_bytes(pickle.dumps(_BadPickle(), protocol=4))
    assert main(["scan", str(malicious_dir), "--fail-on", "HIGH"]) == 1


def test_cli_scan_invalid_hf_target_exits_2(capsys):
    rc = main(["scan", "pickle-bypass-jinja2-ssti", "--fail-on", "HIGH"])
    assert rc == 2
    assert "Invalid HuggingFace Model ID" in capsys.readouterr().err


def test_cli_redteam_and_ui_dispatch(tmp_path: Path):
    out_json = tmp_path / "rt.json"
    with patch(
        "benchmarks.prompt_injection_eval.evaluate_text_prompt_injection",
        return_value={"model": "llama3.2:latest", "overall_ensemble_asr": 0.0},
    ) as mock_rt:
        rc = main(["redteam", "--model", "llama3.2:latest", "--repeats", "1", "--out", str(out_json)])
    assert rc == 0
    mock_rt.assert_called_once_with(model_name="llama3.2:latest", repeats=1)
    assert json.loads(out_json.read_text(encoding="utf-8"))["overall_ensemble_asr"] == 0.0

    with patch("subprocess.run") as mock_run:
        mock_run.return_value.returncode = 0
        rc_ui = main(["ui", "--port", "8505"])
    assert rc_ui == 0
    assert "--server.port" in mock_run.call_args.args[0]


def test_action_yml_structure_is_valid():
    action_path = Path(__file__).resolve().parent.parent / "action.yml"
    data = yaml.safe_load(action_path.read_text(encoding="utf-8"))
    assert data["runs"]["using"] == "composite"
    for key in ("target", "fail-on", "sarif-file", "python-version"):
        assert key in data["inputs"]
    assert "sarif-file" in data["outputs"]
