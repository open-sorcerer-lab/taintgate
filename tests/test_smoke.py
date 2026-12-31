"""Phase 0 smoke tests: package metadata and CLI entry points."""

from __future__ import annotations

import runpy
import subprocess
import sys

import pytest

import taintgate
from taintgate.cli import main


def test_version_constant() -> None:
    assert taintgate.__version__ == "0.1.0"


def test_version_subcommand(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["version"]) == 0
    out = capsys.readouterr().out.strip()
    assert out == f"taintgate {taintgate.__version__}"


def test_version_flag(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    assert f"taintgate {taintgate.__version__}" in capsys.readouterr().out


def test_unknown_command_exits_2(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["definitely-not-a-command"])
    assert excinfo.value.code == 2
    assert "invalid choice" in capsys.readouterr().err


def test_unknown_flag_exits_2(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["--bogus"])
    assert excinfo.value.code == 2
    assert "unrecognized arguments" in capsys.readouterr().err


def test_no_command_prints_help(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([]) == 0
    out = capsys.readouterr().out
    assert "usage: taintgate" in out
    assert "version" in out


def test_main_module_in_process(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "argv", ["taintgate", "version"])
    with pytest.raises(SystemExit) as excinfo:
        runpy.run_module("taintgate", run_name="__main__", alter_sys=False)
    assert excinfo.value.code == 0
    assert capsys.readouterr().out.strip() == f"taintgate {taintgate.__version__}"


def test_module_entrypoint_subprocess() -> None:
    result = subprocess.run(
        [sys.executable, "-m", "taintgate", "version"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0
    assert result.stdout.strip() == f"taintgate {taintgate.__version__}"
