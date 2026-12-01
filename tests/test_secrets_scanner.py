"""Tests for SecretsScanner (regex, redaction, Shannon entropy, tokenizer exclusion)."""

from __future__ import annotations

from phase_1.ingestion.artifact_manifest import ArtifactFile, ArtifactManifest
from phase_1.scanners.phase1_supply_chain.secrets_scanner import SecretsScanner


def _manifest_text(name: str, ext: str, content: str) -> ArtifactManifest:
    return ArtifactManifest(
        model_id="test/secrets",
        files=[ArtifactFile(name=name, size=len(content), file_type=ext, content=content)],
    )


def test_detects_and_redacts_known_secret_patterns():
    aws = "AKIA" + "IOSFODNN7EXAMPLE"
    hf = "hf_" + "aBcDeFgHiJkLmNoPqRsTuVwXyZ12345678"
    gh = "ghp_" + "1234567890abcdefghijklmnopqrstuvwxyz"
    text = f"AWS={aws}\nHF={hf}\nGH={gh}\n"
    findings = SecretsScanner().scan(_manifest_text(".env", "env", text))

    sec1 = [f for f in findings if f["rule_id"] == "LLMSEC-SEC-001"]
    assert len(sec1) == 3
    for f in findings:
        assert aws not in f["issue"]
        assert hf not in f["issue"]
        assert gh not in f["issue"]
        assert "****" in f["issue"]


def test_no_duplicate_entropy_hit_for_regex_matched_token():
    hf = "hf_" + "aBcDeFgHiJkLmNoPqRsTuVwXyZ12345678"
    findings = SecretsScanner().scan(_manifest_text("config.py", "py", f"TOKEN = '{hf}'\n"))
    assert len(findings) == 1
    assert findings[0]["rule_id"] == "LLMSEC-SEC-001"


def test_detects_high_entropy_unknown_secret():
    unknown = "xK9mP2vQ8rT5wZ1nB4cF7hJ0lM3pR6sU9vX2yA5dG"
    findings = SecretsScanner().scan(_manifest_text("app.py", "py", f"KEY = '{unknown}'\n"))
    assert len(findings) == 1
    assert findings[0]["rule_id"] == "LLMSEC-SEC-002"
    assert unknown not in findings[0]["issue"]


def test_excludes_tokenizer_artifacts_from_entropy_false_positives():
    tok_json = (
        '{"model": {"vocab": {'
        '"xK9mP2vQ8rT5wZ1nB4cF7hJ0lM3pR6sU9vX2yA5dG": 100, '
        '"Q29udGluZW50YWxUaW1lWm9uZU9mZmljZXI=": 101'
        "}}}\n"
    )
    for fname, ext in [
        ("tokenizer.json", "json"),
        ("subdir/vocab.json", "json"),
        ("tokenizer_config.json", "json"),
        ("merges.txt", "txt"),
        ("special_tokens_map.json", "json"),
    ]:
        findings = SecretsScanner().scan(_manifest_text(fname, ext, tok_json))
        assert findings == []


def test_explicit_regex_still_catches_real_secret_inside_tokenizer_config():
    hf = "hf_" + "aBcDeFgHiJkLmNoPqRsTuVwXyZ12345678"
    tok_cfg = f'{{"auth_token": "{hf}", "vocab_entry": "xK9mP2vQ8rT5wZ1nB4cF7hJ0lM3pR6sU9vX2yA5dG"}}\n'
    findings = SecretsScanner().scan(_manifest_text("tokenizer_config.json", "json", tok_cfg))
    assert len(findings) == 1
    assert findings[0]["rule_id"] == "LLMSEC-SEC-001"


def test_entropy_calibration_and_identifier_resistance():
    scanner = SecretsScanner()
    assert scanner._entropy("") == 0.0
    assert scanner._entropy("a" * 32) == 0.0
    assert scanner._entropy("xK9mP2vQ8rT5wZ1nB4cF7hJ0lM3pR6sU9vX2yA5dG") > 4.5

    benign_py = (
        "class AutoModelForCausalLMWithValueHead:\n"
        "    pass\n"
        "token_name = 'your_token_placeholder_here'\n"
        "dummy_secret = 'aaaaaaaaaaaaaaaaaaaaaaaa'\n"
        "long_snake_case_identifier_for_testing_purposes = 1\n"
    )
    findings = scanner.scan(_manifest_text("modeling.py", "py", benign_py))
    assert findings == []
