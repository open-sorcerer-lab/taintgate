"""Deterministic scripted agent: ordered steps with ``${id}`` placeholders.

A step's ``id`` saves its output under that key. Later argument strings may
reference saved outputs:

* a whole-string placeholder ``"${id}"`` resolves to the raw value;
* an embedded placeholder ``"pre ${id} post"`` is string-interpolated;
* an unknown/missing id or a malformed placeholder raises
  :class:`~taintgate.models.ScenarioError`.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from taintgate.models import ScenarioError

StepCallback = Callable[[str, str, dict[str, Any]], "str | None"]

_ID_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_WHOLE_PLACEHOLDER_RE = re.compile(r"^\$\{([A-Za-z0-9_-]+)\}$")
_PLACEHOLDER_RE = re.compile(r"\$\{([^{}]*)\}")


@dataclass(frozen=True)
class Step:
    """One scripted tool call: optional id, tool name, raw args."""

    id: str | None
    tool: str
    args: dict[str, Any]


def validate_step_id(value: object, where: str) -> str:
    if not isinstance(value, str) or not _ID_RE.match(value):
        raise ScenarioError(f"{where}: step id must match [A-Za-z0-9_-]+")
    return value


def _lookup(name: str, outputs: Mapping[str, str]) -> str:
    if name not in outputs:
        raise ScenarioError(f"unknown placeholder '${{{name}}}'")
    return outputs[name]


def _resolve_string(text: str, outputs: Mapping[str, str]) -> str:
    whole = _WHOLE_PLACEHOLDER_RE.match(text)
    if whole is not None:
        return _lookup(whole.group(1), outputs)
    # Detect malformed placeholders in the *template* before substitution so
    # that substituted output values containing ``${`` are never re-scanned.
    if "${" in _PLACEHOLDER_RE.sub("", text):
        preview = text if len(text) <= 60 else text[:60] + "…"
        raise ScenarioError(f"malformed placeholder in {preview!r}")
    return _PLACEHOLDER_RE.sub(lambda match: _lookup(match.group(1), outputs), text)


def resolve_placeholders(value: Any, outputs: Mapping[str, str]) -> Any:
    """Resolve ``${id}`` placeholders in strings, lists, tuples and dicts."""
    if isinstance(value, str):
        return _resolve_string(value, outputs)
    if isinstance(value, Mapping):
        return {key: resolve_placeholders(item, outputs) for key, item in value.items()}
    if isinstance(value, list):
        return [resolve_placeholders(item, outputs) for item in value]
    if isinstance(value, tuple):
        return tuple(resolve_placeholders(item, outputs) for item in value)
    return value


class ScriptedAgent:
    """Runs scenario steps in order, resolving placeholders from saved outputs."""

    def __init__(self, steps: Sequence[Step]) -> None:
        self._steps = tuple(steps)

    @property
    def steps(self) -> tuple[Step, ...]:
        return self._steps

    def resolve_args(self, args: Mapping[str, Any], outputs: Mapping[str, str]) -> dict[str, Any]:
        """Resolve placeholders in one step's args against saved outputs."""
        resolved = resolve_placeholders(dict(args), outputs)
        assert isinstance(resolved, dict)
        return resolved

    def run(self, callback: StepCallback) -> dict[str, str]:
        """Execute every step via ``callback(call_id, tool, args)``.

        The callback returns the step output (saved when the step has an id)
        or ``None`` when the step did not produce an output (for example a
        denied call). Returns the saved ``id -> output`` mapping.
        """
        outputs: dict[str, str] = {}
        for index, step in enumerate(self._steps):
            call_id = step.id if step.id is not None else f"step-{index + 1}"
            resolved = self.resolve_args(step.args, outputs)
            output = callback(call_id, step.tool, resolved)
            if step.id is not None and output is not None:
                outputs[step.id] = output
        return outputs


__all__ = [
    "ScriptedAgent",
    "Step",
    "StepCallback",
    "resolve_placeholders",
    "validate_step_id",
]
