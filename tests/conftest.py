"""Shared test fixtures: network isolation, sandbox directory and scenarios."""

from __future__ import annotations

import os
import socket
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCENARIOS_DIR = REPO_ROOT / "scenarios"


@pytest.fixture(autouse=True)
def no_network(
    request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch
) -> Iterator[None]:
    """Make any real network call fail loudly in every test.

    The only exception is a test explicitly marked ``live`` while
    ``TAINTGATE_LIVE=1`` is set (the opt-in local Ollama smoke test). Without
    that opt-in the marker has no effect and sockets stay blocked.
    """
    if (
        request.node.get_closest_marker("live") is not None
        and os.environ.get("TAINTGATE_LIVE") == "1"
    ):
        yield
        return

    def blocked(*args: object, **kwargs: object) -> object:
        raise AssertionError("network access is disabled in tests")

    monkeypatch.setattr(socket, "socket", blocked)
    monkeypatch.setattr(socket, "create_connection", blocked)
    monkeypatch.setattr(socket, "getaddrinfo", blocked)
    yield


@pytest.fixture
def sandbox_dir(tmp_path: Path) -> Path:
    """A fresh writable directory for sink files."""
    path = tmp_path / "sandbox"
    path.mkdir()
    return path


@pytest.fixture
def scenario() -> Callable[[str], Path]:
    """Resolve a bundled scenario name to its path."""

    def _scenario(name: str) -> Path:
        filename = name if name.endswith(".yaml") else f"{name}.yaml"
        path = SCENARIOS_DIR / filename
        assert path.exists(), f"missing scenario {path}"
        return path

    return _scenario
