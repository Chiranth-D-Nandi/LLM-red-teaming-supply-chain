"""Tests for CWE-502 SerializationScanner (pickle opcodes & PyTorch ZIP checkpoints)."""

from __future__ import annotations

import io
import os
import pickle
import zipfile

from phase_1.ingestion.artifact_manifest import ArtifactFile, ArtifactManifest
from phase_1.scanners.phase1_supply_chain.serialization_scanner import SerializationScanner


class _MaliciousSystem:
    def __reduce__(self):
        return (os.system, ("echo benign_test",))


class _MaliciousEval:
    def __reduce__(self):
        return (eval, ("1 + 1",))


class _MaliciousExec:
    def __reduce__(self):
        return (exec, ("x = 1",))


def _manifest_for(name: str, ext: str, data: bytes) -> ArtifactManifest:
    return ArtifactManifest(
        model_id="test/pickle",
        files=[ArtifactFile(name=name, size=len(data), file_type=ext, content_bytes=data)],
    )


def test_detects_proto2_global_os_system():
    scanner = SerializationScanner()
    data = pickle.dumps(_MaliciousSystem(), protocol=2)
    findings = scanner.scan(_manifest_for("bad_p2.pkl", "pkl", data))
    rule_ids = [f["rule_id"] for f in findings]
    assert "LLMSEC-ART-001" in rule_ids
    assert "LLMSEC-ART-002" in rule_ids
    assert any("os.system" in f["issue"] for f in findings if f["rule_id"] == "LLMSEC-ART-002")


def test_detects_proto4_stack_global_os_system():
    scanner = SerializationScanner()
    data = pickle.dumps(_MaliciousSystem(), protocol=4)
    findings = scanner.scan(_manifest_for("bad_p4.pkl", "pkl", data))
    assert any(
        f["rule_id"] == "LLMSEC-ART-002" and "os.system" in f["issue"]
        for f in findings
    )


def test_detects_proto0_inst_opcode():
    scanner = SerializationScanner()
    # Hand-crafted protocol 0 INST opcode invoking os.system
    proto0_inst = b"(S'echo hi'\nios\nsystem\n."
    findings = scanner.scan(_manifest_for("inst.pkl", "pkl", proto0_inst))
    assert any(
        f["rule_id"] == "LLMSEC-ART-002" and "os.system" in f["issue"]
        for f in findings
    )


def test_detects_eval_and_exec_reduce():
    scanner = SerializationScanner()
    for obj, expected in [(_MaliciousEval(), "builtins.eval"), (_MaliciousExec(), "builtins.exec")]:
        data = pickle.dumps(obj, protocol=4)
        findings = scanner.scan(_manifest_for("bad.pkl", "pkl", data))
        assert any(
            f["rule_id"] == "LLMSEC-ART-002" and expected in f["issue"]
            for f in findings
        )


def test_detects_malicious_pickle_inside_pytorch_zip_checkpoint():
    scanner = SerializationScanner()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("archive/data.pkl", pickle.dumps(_MaliciousSystem(), protocol=4))
    findings = scanner.scan(_manifest_for("model.pt", "pt", buf.getvalue()))
    rule_ids = [f["rule_id"] for f in findings]
    assert "LLMSEC-ART-003" in rule_ids
    assert "LLMSEC-ART-002" in rule_ids


def test_no_opcode_false_positive_on_clean_dict_pickle():
    scanner = SerializationScanner()
    clean_data = pickle.dumps(
        {"layer.0.weight": [0.1, -0.2, 0.3], "meta": {"arch": "llama", "dim": 4096}},
        protocol=4,
    )
    findings = scanner.scan(_manifest_for("clean.pkl", "pkl", clean_data))
    assert [f["rule_id"] for f in findings] == ["LLMSEC-ART-001"]
    assert findings[0]["severity"] == "MEDIUM"


def test_format_only_pickle_downgrades_to_low_when_safetensors_exists():
    scanner = SerializationScanner()
    clean_data = pickle.dumps({"w": [1.0, 2.0]}, protocol=4)
    m = ArtifactManifest(
        model_id="test/mixed",
        files=[
            ArtifactFile(name="clean.pkl", size=len(clean_data), file_type="pkl", content_bytes=clean_data),
            ArtifactFile(name="model.safetensors", size=1024, file_type="safetensors"),
        ],
    )
    findings = scanner.scan(m)
    assert [f["rule_id"] for f in findings] == ["LLMSEC-ART-001"]
    assert findings[0]["severity"] == "LOW"


def test_no_opcode_false_positive_on_clean_pytorch_like_zip():
    from collections import OrderedDict

    scanner = SerializationScanner()
    state_dict = OrderedDict([("encoder.weight", [1.0, 2.0]), ("encoder.bias", [0.0, 0.1])])
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("archive/data.pkl", pickle.dumps(state_dict, protocol=2))
    findings = scanner.scan(_manifest_for("weights.bin", "bin", buf.getvalue()))
    assert [f["rule_id"] for f in findings] == ["LLMSEC-ART-003"]


def test_handles_malformed_pickle_gracefully():
    scanner = SerializationScanner()
    findings = scanner.scan(_manifest_for("corrupt.pkl", "pkl", b"\x80\x04\xff\xfe\xfd"))
    assert [f["rule_id"] for f in findings] == ["LLMSEC-ART-001"]


def test_resists_mark_pop_mark_stack_evasion_bypass():
    scanner = SerializationScanner()
    # Proto 4: push 'os', then MARK + garbage + POP_MARK, push 'system', then MARK+POP_MARK+MARK+POP_MARK, then STACK_GLOBAL
    evasion_payload = (
        b"\x80\x04"
        b"\x8c\x02os"
        b"("
        b"\x8c\x07ignored"
        b"K\x2a"
        b"1"
        b"\x8c\x06system"
        b"(1(1"
        b"\x93"
        b"\x8c\x04echo\x85R."
    )
    findings = scanner.scan(_manifest_for("evasion.pkl", "pkl", evasion_payload))
    assert any(
        f["rule_id"] == "LLMSEC-ART-002" and "os.system" in f["issue"]
        for f in findings
    )
