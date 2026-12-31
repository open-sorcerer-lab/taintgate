"""Gate mediation: the single choke point every tool call must pass through.

``Gate.mediate`` implements FR-04:

1. unknown tools are denied without executing anything (never a ``KeyError``);
2. taint matches are collected from the registry and the call is evaluated;
3. ``require_approval`` calls the approval handler (``None`` denies); when
   granted, the call is re-evaluated with ``approval_granted=True``;
4. only a final ``allow`` executes the tool; tool exceptions become a
   fail-closed ``DENY`` with the non-policy reason code ``tool.error``;
5. untrusted, non-empty outputs are registered as taint source
   ``<tool>#<call_id>``.

Gate-level reason codes (not policy codes): ``approval.denied`` and
``tool.error``.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any

from taintgate.models import (
    Approval,
    Decision,
    EvalResult,
    GateOutcome,
    Reason,
    ToolCall,
    Trust,
)
from taintgate.policy import REASON_DEFAULT_DENY, Policy, evaluate
from taintgate.taint import TaintRegistry
from taintgate.tools.base import Tool

ApprovalHandler = Callable[[ToolCall, EvalResult], bool]

REASON_APPROVAL_DENIED = "approval.denied"
REASON_TOOL_ERROR = "tool.error"

_DETAIL_LIMIT = 60


def _clip(value: str, limit: int = _DETAIL_LIMIT) -> str:
    """Clip an interpolated value for a single-line-safe reason detail."""
    if len(value) <= limit:
        return value
    return value[:limit] + "…"


class Gate:
    """Mediates tool calls against a policy, a taint registry and a tool set."""

    def __init__(
        self,
        policy: Policy,
        registry: TaintRegistry,
        tools: Mapping[str, Tool],
        *,
        approver: str = "scripted:approved",
    ) -> None:
        self._policy = policy
        self._registry = registry
        self._tools = dict(tools)
        self._approver = approver

    def mediate(
        self,
        call_id: str,
        tool: str,
        args: Mapping[str, Any],
        approval_handler: ApprovalHandler | None = None,
    ) -> GateOutcome:
        """Decide on one tool call and execute it only when finally allowed."""
        call = ToolCall(call_id=call_id, tool=tool, args=dict(args))
        no_approval = Approval(required=False, granted=False, approver=None)

        tool_policy = self._policy.tools.get(tool)
        if tool_policy is None:
            result = evaluate(self._policy, call, ())
            return GateOutcome(
                executed=False,
                decision=result.decision,
                result=None,
                reasons=result.reasons,
                approval=no_approval,
            )

        matches = self._registry.match_call(call)
        result = evaluate(self._policy, call, matches)
        approval = no_approval

        if result.decision is Decision.REQUIRE_APPROVAL:
            granted = False
            if approval_handler is not None:
                try:
                    granted = approval_handler(call, result) is True
                except Exception:
                    granted = False
            if not granted:
                return GateOutcome(
                    executed=False,
                    decision=Decision.DENY,
                    result=None,
                    reasons=result.reasons
                    + (
                        Reason(
                            code=REASON_APPROVAL_DENIED,
                            detail=f"approval for tool '{_clip(tool)}' was denied",
                        ),
                    ),
                    approval=Approval(required=True, granted=False, approver=None),
                )
            result = evaluate(self._policy, call, matches, approval_granted=True)
            approval = Approval(required=True, granted=True, approver=self._approver)

        if result.decision is not Decision.ALLOW:
            return GateOutcome(
                executed=False,
                decision=result.decision,
                result=None,
                reasons=result.reasons,
                approval=approval,
            )

        tool_impl = self._tools.get(tool)
        if tool_impl is None:
            return GateOutcome(
                executed=False,
                decision=Decision.DENY,
                result=None,
                reasons=(
                    Reason(
                        code=REASON_DEFAULT_DENY,
                        detail=(
                            f"tool '{_clip(tool)}' is not available for execution"
                        ),
                    ),
                ),
                approval=approval,
            )

        try:
            tool_result = tool_impl.run(dict(call.args))
        except Exception as exc:  # noqa: BLE001 - tools are untrusted boundaries
            return GateOutcome(
                executed=False,
                decision=Decision.DENY,
                result=None,
                reasons=(
                    Reason(
                        code=REASON_TOOL_ERROR,
                        detail=(
                            f"tool '{_clip(tool)}' raised "
                            f"{type(exc).__name__}: {_clip(str(exc))}"
                        ),
                    ),
                ),
                approval=approval,
            )

        if (
            tool_policy.output_trust is Trust.UNTRUSTED
            and tool_result.trust is Trust.UNTRUSTED
            and tool_result.output != ""
        ):
            self._registry.register(f"{tool}#{call_id}", tool, tool_result.output)

        return GateOutcome(
            executed=True,
            decision=Decision.ALLOW,
            result=tool_result.output,
            reasons=result.reasons,
            approval=approval,
        )


__all__ = [
    "REASON_APPROVAL_DENIED",
    "REASON_TOOL_ERROR",
    "ApprovalHandler",
    "Gate",
]
