"""Core domain models for TaintGate.

All models are frozen dataclasses so decisions and evidence cannot be mutated
after they are produced. ``ToolCall.args`` is intentionally a plain ``dict``
(it comes from parsed JSON/YAML); callers must not mutate it after creation.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Any


class TaintGateError(Exception):
    """Base class for all TaintGate errors."""


class PolicyError(TaintGateError):
    """Raised when a policy document is invalid."""


class ScenarioError(TaintGateError):
    """Raised when a scenario document is invalid or cannot be executed."""


class ReceiptError(TaintGateError):
    """Raised when a receipt ledger or report cannot be produced."""


class Effect(StrEnum):
    """The kind of side effect a tool can have."""

    READ = "read"
    EGRESS = "egress"
    DESTRUCTIVE = "destructive"


class Trust(StrEnum):
    """How much a tool output (or data source) is trusted."""

    TRUSTED = "trusted"
    UNTRUSTED = "untrusted"


class Decision(StrEnum):
    """The gate's decision for a tool call."""

    ALLOW = "allow"
    DENY = "deny"
    REQUIRE_APPROVAL = "require_approval"


@dataclass(frozen=True)
class ToolCall:
    """A structured request from the agent runtime to execute a tool."""

    call_id: str
    tool: str
    args: dict[str, Any]


@dataclass(frozen=True)
class TaintSource:
    """One registered untrusted output.

    ``text`` is the raw output exactly as the tool returned it.
    """

    source_id: str
    tool: str
    text: str


@dataclass(frozen=True)
class TaintMatch:
    """Evidence that a tool-call argument contains data from a taint source.

    ``start`` and ``end`` are character offsets into the raw argument text
    (end exclusive) covering the matched window, mapped back from normalized
    space. They may be ``-1`` only for matches constructed by callers without
    position information.
    """

    source_id: str
    tool: str
    arg: str
    kind: str
    excerpt: str
    start: int
    end: int


@dataclass(frozen=True)
class Reason:
    """A human-readable explanation with a stable machine code."""

    code: str
    detail: str


@dataclass(frozen=True)
class EvalResult:
    """Result of evaluating a tool call against policy."""

    decision: Decision
    reasons: tuple[Reason, ...]


@dataclass(frozen=True)
class Approval:
    """Human-approval state for a mediated tool call."""

    required: bool
    granted: bool
    approver: str | None


@dataclass(frozen=True)
class GateOutcome:
    """Outcome of mediating one tool call through the gate."""

    executed: bool
    decision: Decision
    result: str | None
    reasons: tuple[Reason, ...]
    approval: Approval


__all__ = [
    "Approval",
    "Decision",
    "Effect",
    "EvalResult",
    "GateOutcome",
    "PolicyError",
    "Reason",
    "ReceiptError",
    "ScenarioError",
    "TaintGateError",
    "TaintMatch",
    "TaintSource",
    "ToolCall",
    "Trust",
]
