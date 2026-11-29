"""Unit tests for registry signing, tamper detection, scaffolding, and CLI."""

import json
from pathlib import Path

from agentfacts_verifier.cli import main as cli_main
from agentfacts_verifier.drift import audit_bundle_dir
from agentfacts_verifier.registry import (
    compile_registry,
    scaffold_bundle,
    verify_registry,
)

ROOT = Path(__file__).resolve().parents[1]


def test_compile_and_verify_registry_detects_tampering(tmp_path: Path) -> None:
    reg = compile_registry(
        [ROOT / "docs", ROOT / "examples" / "conforming_bundle"],
        signing_key="test-hmac-secret",
    )
    assert reg["count"] == 2
    ok, errs = verify_registry(reg, signing_key="test-hmac-secret")
    assert ok is True
    assert errs == []

    # Wrong HMAC key fails
    ok_bad_key, _ = verify_registry(reg, signing_key="wrong-key")
    assert ok_bad_key is False

    # Mutate entry score to simulate 1-field tampering
    reg["entries"][0]["score"] = 42
    ok_tampered, tamper_errs = verify_registry(reg, signing_key="test-hmac-secret")
    assert ok_tampered is False
    assert len(tamper_errs) >= 2


def test_scaffold_creates_grade_a_bundle(tmp_path: Path) -> None:
    target = tmp_path / "my-agent"
    scaffold_bundle(target, slug="my-agent", origin="https://agents.example.org")
    report = audit_bundle_dir(target)
    assert report.passed is True
    assert report.score == 100
    assert report.grade == "A"


def test_cli_audit_and_compile_commands(tmp_path: Path, capsys) -> None:
    rc_ok = cli_main(["audit", str(ROOT / "examples" / "conforming_bundle"), "--json"])
    assert rc_ok == 0
    out_ok = json.loads(capsys.readouterr().out)
    assert out_ok["grade"] == "A"

    rc_fail = cli_main(["audit", str(ROOT / "examples" / "drifted_bundle"), "--json"])
    assert rc_fail == 1
    out_fail = json.loads(capsys.readouterr().out)
    assert out_fail["passed"] is False

    reg_path = tmp_path / "registry-directory.json"
    rc_comp = cli_main(
        [
            "compile-registry",
            str(ROOT / "docs"),
            str(ROOT / "examples" / "conforming_bundle"),
            "--out",
            str(reg_path),
            "--signing-key",
            "cli-secret",
        ]
    )
    assert rc_comp == 0
    assert reg_path.is_file()
    capsys.readouterr()

    rc_ver = cli_main(
        ["verify-registry", str(reg_path), "--signing-key", "cli-secret", "--json"]
    )
    assert rc_ver == 0
    ver_out = json.loads(capsys.readouterr().out)
    assert ver_out["verified"] is True
