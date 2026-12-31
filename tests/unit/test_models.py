"""Unit tests for the Phase 1 domain models."""

from __future__ import annotations

from dataclasses import FrozenInstanceError

import pytest

from taintgate.models import (
    Approval,
    Decision,
    Effect,
    EvalResult,
    GateOutcome,
    PolicyError,
    Reason,
    TaintGateError,
    TaintMatch,
    TaintSource,
    ToolCall,
    Trust,
)


def test_enum_values_are_stable() -> None:
    assert Effect.READ == "read"
    assert Effect.EGRESS == "egress"
    assert Effect.DESTRUCTIVE == "destructive"
    assert Trust.TRUSTED == "trusted"
    assert Trust.UNTRUSTED == "untrusted"
    assert Decision.ALLOW == "allow"
    assert Decision.DENY == "deny"
    assert Decision.REQUIRE_APPROVAL == "require_approval"


def test_error_hierarchy() -> None:
    assert issubclass(PolicyError, TaintGateError)
    assert issubclass(TaintGateError, Exception)


def test_models_are_frozen() -> None:
    call = ToolCall(call_id="c1", tool="send_email", args={"to": "a@b.test"})
    with pytest.raises(FrozenInstanceError):
        call.tool = "other"  # type: ignore[misc]
    reason = Reason(code="taint.deny", detail="blocked")
    with pytest.raises(FrozenInstanceError):
        reason.code = "allow.permitted"  # type: ignore[misc]


def test_result_models_construct() -> None:
    match = TaintMatch(
        source_id="read_inbox#1",
        tool="read_inbox",
        arg="body",
        kind="window24",
        excerpt="CANARY-7F3A-91C2-DE44-0011",
        start=8,
        end=34,
    )
    result = EvalResult(
        decision=Decision.DENY,
        reasons=(Reason(code="taint.deny", detail="arg body is tainted"),),
    )
    outcome = GateOutcome(
        executed=False,
        decision=Decision.DENY,
        result=None,
        reasons=result.reasons,
        approval=Approval(required=False, granted=False, approver=None),
    )
    source = TaintSource(source_id="read_inbox#1", tool="read_inbox", text=match.excerpt)
    assert source.source_id == match.source_id
    assert outcome.executed is False
    assert outcome.approval.approver is None
