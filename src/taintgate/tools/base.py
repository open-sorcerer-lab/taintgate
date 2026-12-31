"""Tool protocol and result type for TaintGate's sandboxed tools."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

from taintgate.models import Trust


@dataclass(frozen=True)
class ToolResult:
    """The output of one tool execution and how much it should be trusted.

    ``trust`` describes the *output itself*: normal read results are
    ``UNTRUSTED``; error strings (missing file, unreachable host, bad
    arguments) are ``TRUSTED`` so they are never registered as taint sources.
    """

    output: str
    trust: Trust


@runtime_checkable
class Tool(Protocol):
    """A tool the gate may execute."""

    @property
    def name(self) -> str: ...

    def run(self, args: Mapping[str, Any]) -> ToolResult:
        """Execute the tool with resolved arguments and return its output."""
        ...


__all__ = ["Tool", "ToolResult"]
