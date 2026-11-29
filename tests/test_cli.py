"""CLI tests — Baysöz Labs <baysozlabs@proton.me>."""

import json
from pathlib import Path

from baysoz_cachedeception import ATTRIBUTION
from baysoz_cachedeception.cli import main

FIXTURE = "tests/fixtures/adversarial-deployment.json"
SAFE_FIXTURE = "tests/fixtures/hardened-deployment.json"


def test_version_and_help_are_attributed(capsys) -> None:
    try:
        main(["--version"])
    except SystemExit as exc:
        assert exc.code == 0
    assert ATTRIBUTION in capsys.readouterr().out

    try:
        main(["--help"])
    except SystemExit as exc:
        assert exc.code == 0
    assert ATTRIBUTION in capsys.readouterr().out


def test_scan_text_exit_code(capsys) -> None:
    assert main(["scan", FIXTURE]) == 1
    assert "CACHE-003" in capsys.readouterr().out


def test_scan_hardened_passes(capsys) -> None:
    assert main(["scan", SAFE_FIXTURE]) == 0
    assert "No cache-policy violations" in capsys.readouterr().out


def test_scan_json_and_sarif_formats(capsys) -> None:
    assert main(["scan", FIXTURE, "--format", "json", "--fail-on", "none"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["attribution"] == ATTRIBUTION

    assert main(["scan", FIXTURE, "--format", "sarif", "--fail-on", "none"]) == 0
    sarif = json.loads(capsys.readouterr().out)
    assert sarif["version"] == "2.1.0"


def test_scan_output_file(tmp_path: Path, capsys) -> None:
    target = tmp_path / "report.sarif"
    assert main(["scan", FIXTURE, "--format", "sarif", "--output", str(target)]) == 1
    assert json.loads(target.read_text())["version"] == "2.1.0"
    assert capsys.readouterr().out == ""


def test_profiles_and_rules(capsys) -> None:
    assert main(["profiles"]) == 0
    output = capsys.readouterr().out
    assert "azure-front-door" in output
    assert ATTRIBUTION in output
    assert main(["rules"]) == 0
    assert "CACHE-015" in capsys.readouterr().out


def test_tribunal_is_unanimous(capsys) -> None:
    assert main(["tribunal"]) == 0
    assert "VERDICT: UNANIMOUS PASS" in capsys.readouterr().out
    assert main(["tribunal", "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["unanimous"] is True


def test_missing_config_returns_configuration_error(capsys) -> None:
    assert main(["scan", "tests/fixtures/does-not-exist.json"]) == 2
    assert "error:" in capsys.readouterr().err
