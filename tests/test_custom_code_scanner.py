"""Tests for AST-based CustomCodeScanner (CWE-829)."""

from __future__ import annotations

from phase_1.ingestion.artifact_manifest import ArtifactManifest
from phase_1.scanners.phase1_supply_chain.custom_code_scanner import CustomCodeScanner


def _manifest_py(code: str, filename: str = "modeling_custom.py") -> ArtifactManifest:
    return ArtifactManifest(model_id="test/ast", files=[], python_files={filename: code})


def test_flags_direct_shell_execution_sinks():
    code = (
        "import os, subprocess\n"
        "def run():\n"
        "    os.system('id')\n"
        "    subprocess.Popen(['ls'])\n"
    )
    findings = CustomCodeScanner().scan(_manifest_py(code))
    assert len(findings) == 2
    assert all(f["rule_id"] == "LLMSEC-AST-001" for f in findings)
    assert all(f["severity"] == "CRITICAL" for f in findings)


def test_flags_aliased_and_from_imports():
    code = (
        "from os import system as run_cmd\n"
        "import subprocess as sp\n"
        "def f():\n"
        "    run_cmd('echo hi')\n"
        "    sp.run(['echo', 'ok'])\n"
    )
    findings = CustomCodeScanner().scan(_manifest_py(code))
    assert len(findings) == 2
    assert all(f["rule_id"] == "LLMSEC-AST-001" for f in findings)


def test_flags_chained_outbound_network_calls():
    code = (
        "import requests, urllib.request, socket\n"
        "def exfil():\n"
        "    requests.post('https://example.com', json={})\n"
        "    urllib.request.urlopen('https://example.com')\n"
        "    socket.socket()\n"
    )
    findings = CustomCodeScanner().scan(_manifest_py(code))
    assert len(findings) == 3
    assert all(f["rule_id"] == "LLMSEC-AST-002" for f in findings)
    assert all(f["severity"] == "HIGH" for f in findings)


def test_flags_dangerous_builtins_and_dynamic_imports():
    code = (
        "import importlib\n"
        "def dyn(x):\n"
        "    eval(x)\n"
        "    exec(x)\n"
        "    importlib.import_module('os')\n"
    )
    findings = CustomCodeScanner().scan(_manifest_py(code))
    assert len(findings) == 3
    assert all(f["rule_id"] == "LLMSEC-AST-003" for f in findings)


def test_zero_false_positives_on_clean_pytorch_modeling_script():
    clean_code = """
import math
import torch
import torch.nn as nn
import torch.nn.functional as F

class RotaryEmbedding(nn.Module):
    def __init__(self, dim: int, base: int = 10000):
        super().__init__()
        inv_freq = 1.0 / (base ** (torch.arange(0, dim, 2).float() / dim))
        self.register_buffer("inv_freq", inv_freq)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        freqs = torch.einsum("i,j->ij", torch.arange(x.shape[1]), self.inv_freq)
        return F.softmax(freqs / math.sqrt(x.shape[-1]), dim=-1)
"""
    findings = CustomCodeScanner().scan(_manifest_py(clean_code, "modeling_clean.py"))
    assert findings == []


def test_handles_syntax_error_gracefully():
    findings = CustomCodeScanner().scan(_manifest_py("def broken(:\n    pass\n"))
    assert findings == []
