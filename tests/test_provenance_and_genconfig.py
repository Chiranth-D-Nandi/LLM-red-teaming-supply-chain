"""Tests for ProvenanceScanner and GenerationConfigScanner."""

from __future__ import annotations

from phase_1.ingestion.artifact_manifest import ArtifactFile, ArtifactManifest
from phase_1.scanners.phase1_supply_chain.provenance_scanner import ProvenanceScanner
from phase_1.scanners.phase2_static_config.generation_config_scanner import GenerationConfigScanner


def test_provenance_missing_readme():
    m = ArtifactManifest(model_id="t/prov", files=[])
    findings = ProvenanceScanner().scan(m)
    assert [f["rule_id"] for f in findings] == ["PROV-001"]


def test_provenance_incomplete_card_and_missing_license():
    m = ArtifactManifest(model_id="t/prov", files=[], model_card_text="# My Model\nIntended use only.")
    findings = ProvenanceScanner().scan(m)
    rule_ids = [f["rule_id"] for f in findings]
    assert "PROV-002" in rule_ids
    assert "PROV-003" in rule_ids


def test_provenance_complete_card_and_license_clean():
    card = (
        "## Intended Use\nDemo\n## Limitations\nNone\n"
        "## Training Data\nPublic\n## Evaluation\nMMLU\n## Ethical Considerations\nSafe\n"
    )
    m = ArtifactManifest(
        model_id="t/prov",
        files=[ArtifactFile(name="LICENSE", size=100, file_type="")],
        model_card_text=card,
    )
    assert ProvenanceScanner().scan(m) == []


def test_generation_config_missing_and_violations():
    scanner = GenerationConfigScanner()
    missing = scanner.scan(ArtifactManifest(model_id="t/gen", files=[], generation_config=None))
    assert [f["rule_id"] for f in missing] == ["GEN-000"]

    bad_cfg = {"max_new_tokens": 16384, "temperature": 2.0, "repetition_penalty": 1.0}
    bad = scanner.scan(ArtifactManifest(model_id="t/gen", files=[], generation_config=bad_cfg))
    assert {f["rule_id"] for f in bad} == {"GEN-001", "GEN-002", "GEN-003"}


def test_generation_config_safe_passes():
    safe_cfg = {"max_new_tokens": 1024, "temperature": 0.7, "repetition_penalty": 1.1}
    m = ArtifactManifest(model_id="t/gen", files=[], generation_config=safe_cfg)
    assert GenerationConfigScanner().scan(m) == []
