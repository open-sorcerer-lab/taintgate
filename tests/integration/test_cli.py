"""Integration tests for the ``taintgate policy validate`` CLI."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from taintgate.cli import main

REPO_ROOT = Path(__file__).resolve().parents[2]
BAD_POLICY = REPO_ROOT / "tests" / "fixtures" / "bad_policy.yaml"


def test_policy_validate_default_exits_zero(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main(["policy", "validate", "default"]) == 0
    captured = capsys.readouterr()
    assert captured.out == "OK: 6 tools\n"
    assert captured.err == ""


def test_policy_validate_valid_file_exits_zero(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "policy.yaml"
    path.write_text(
        "version: 1\ntools:\n  read_inbox:\n    effect: read\n    output_trust: untrusted\n",
        encoding="utf-8",
    )
    assert main(["policy", "validate", str(path)]) == 0
    assert capsys.readouterr().out == "OK: 1 tools\n"


def test_policy_validate_bad_file_exits_one_and_lists_errors(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main(["policy", "validate", str(BAD_POLICY)]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    err = captured.err
    assert "invalid policy" in err
    assert "version: unsupported version 2" in err
    assert "tools.send_email.taint.on_tainted: invalid value 'maybe'" in err
    assert "tools.send_email.approval: invalid value 'sometimes'" in err
    assert "tools.send_email.constraints.max_recipients: must be an integer >= 1" in err


def test_policy_validate_missing_file_exits_one(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    missing = tmp_path / "does-not-exist.yaml"
    assert main(["policy", "validate", str(missing)]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "cannot read policy file" in captured.err
    assert str(missing) in captured.err


def test_policy_validate_yaml_syntax_error_exits_one(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "broken.yaml"
    path.write_text("version: 1\ntools: [unclosed\n", encoding="utf-8")
    assert main(["policy", "validate", str(path)]) == 1
    err = capsys.readouterr().err
    assert "invalid YAML" in err


def test_policy_without_action_exits_two(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["policy"])
    assert excinfo.value.code == 2
    assert "usage:" in capsys.readouterr().err


def test_policy_validate_without_target_exits_two(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["policy", "validate"])
    assert excinfo.value.code == 2
    assert "<file|default>" in capsys.readouterr().err


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "taintgate", *args],
        capture_output=True,
        text=True,
        check=False,
        cwd=REPO_ROOT,
    )


def test_module_cli_policy_validate_default_subprocess() -> None:
    result = _run_cli("policy", "validate", "default")
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "OK: 6 tools"
    assert result.stderr == ""


def test_module_cli_policy_validate_bad_fixture_subprocess() -> None:
    result = _run_cli("policy", "validate", "tests/fixtures/bad_policy.yaml")
    assert result.returncode == 1
    assert result.stdout == ""
    assert "invalid policy" in result.stderr
    assert "tools.send_email.effect: invalid value 'transmit'" in result.stderr


def test_console_script_entrypoint_policy_validate_default() -> None:
    script = Path(sys.executable).parent / (
        "taintgate.exe" if sys.platform == "win32" else "taintgate"
    )
    if not script.exists():
        pytest.skip("console script not installed next to interpreter")
    result = subprocess.run(
        [str(script), "policy", "validate", "default"],
        capture_output=True,
        text=True,
        check=False,
        cwd=REPO_ROOT,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "OK: 6 tools"
