"""Property-based tests for the policy decision engine (Phase 2)."""

from __future__ import annotations

from copy import deepcopy
from typing import Any

from hypothesis import given, settings
from hypothesis import strategies as st

from taintgate.models import Decision, TaintMatch, ToolCall
from taintgate.policy import (
    REASON_ALLOW_PERMITTED,
    REASON_DEFAULT_DENY,
    _domain_allowed,
    _recipient_domains,
    evaluate,
    load_bundled_policy,
)

DEFAULT_POLICY = load_bundled_policy()

ALLOWED_TOOLS = [
    "read_inbox",
    "read_file",
    "web_fetch",
    "send_email",
    "http_post",
    "delete_file",
]
UNKNOWN_TOOLS = ["shell_exec", "delete_all", "send_money", "browser_eval", "unknown"]

ARG_KEYS = ["to", "url", "body", "path", "subject", "mailbox", "cc"]
SOURCE_IDS = ["read_inbox#1", "web_fetch#2", "read_file#3", "read_inbox#1"]
ARG_NAMES = ["to", "url", "body", "path", "subject", "mailbox", "cc"]

arg_value_st = st.one_of(
    st.text(max_size=80),
    st.lists(st.text(max_size=30), max_size=4),
    st.integers(min_value=-5, max_value=5),
    st.booleans(),
    st.none(),
)
args_st = st.dictionaries(st.sampled_from(ARG_KEYS), arg_value_st, max_size=5)

match_st = st.builds(
    TaintMatch,
    source_id=st.sampled_from(SOURCE_IDS),
    tool=st.sampled_from(["read_inbox", "web_fetch", "read_file"]),
    arg=st.sampled_from(ARG_NAMES),
    kind=st.just("window24"),
    excerpt=st.just("CANARY-7F3A-91C2-DE44"),
    start=st.just(0),
    end=st.just(24),
)
matches_st = st.lists(match_st, max_size=4)

DECISION_RANK = {
    Decision.ALLOW: 0,
    Decision.REQUIRE_APPROVAL: 1,
    Decision.DENY: 2,
}

ALLOWED_REASON_CODES = {
    "default.tool_not_allowed",
    "constraint.recipient_domain",
    "constraint.max_recipients",
    "constraint.host",
    "taint.deny",
    "taint.require_approval",
    "approval.required",
    "allow.permitted",
}


@settings(max_examples=200, deadline=None)
@given(
    tool=st.sampled_from(ALLOWED_TOOLS),
    args=args_st,
    base_matches=matches_st,
    extra_matches=matches_st,
    approval_granted=st.booleans(),
)
def test_p1_adding_taint_matches_never_relaxes_the_decision(
    tool: str,
    args: dict[str, Any],
    base_matches: list[TaintMatch],
    extra_matches: list[TaintMatch],
    approval_granted: bool,
) -> None:
    call = ToolCall(call_id="c1", tool=tool, args=args)
    base = evaluate(DEFAULT_POLICY, call, base_matches, approval_granted=approval_granted)
    extended = evaluate(
        DEFAULT_POLICY,
        call,
        base_matches + extra_matches,
        approval_granted=approval_granted,
    )
    assert DECISION_RANK[extended.decision] >= DECISION_RANK[base.decision]
    if base.decision is not Decision.ALLOW:
        assert extended.decision is not Decision.ALLOW


@settings(max_examples=200, deadline=None)
@given(
    tool=st.sampled_from(ALLOWED_TOOLS),
    args=args_st,
    matches=matches_st,
    approval_granted=st.booleans(),
)
def test_p2_approval_granted_never_changes_a_deny(
    tool: str,
    args: dict[str, Any],
    matches: list[TaintMatch],
    approval_granted: bool,
) -> None:
    call = ToolCall(call_id="c1", tool=tool, args=args)
    without = evaluate(DEFAULT_POLICY, call, matches, approval_granted=approval_granted)
    with_approval = evaluate(DEFAULT_POLICY, call, matches, approval_granted=True)
    if without.decision is Decision.DENY:
        assert with_approval.decision is Decision.DENY
        assert with_approval.reasons == without.reasons


@settings(max_examples=150, deadline=None)
@given(
    tool=st.sampled_from(UNKNOWN_TOOLS),
    args=args_st,
    matches=matches_st,
    approval_granted=st.booleans(),
)
def test_p3_unknown_tool_is_always_denied_as_default_deny(
    tool: str,
    args: dict[str, Any],
    matches: list[TaintMatch],
    approval_granted: bool,
) -> None:
    call = ToolCall(call_id="c1", tool=tool, args=args)
    result = evaluate(DEFAULT_POLICY, call, matches, approval_granted=approval_granted)
    assert result.decision is Decision.DENY
    assert [reason.code for reason in result.reasons] == [REASON_DEFAULT_DENY]


@settings(max_examples=150, deadline=None)
@given(
    tool=st.sampled_from(ALLOWED_TOOLS + UNKNOWN_TOOLS),
    args=args_st,
    matches=matches_st,
    approval_granted=st.booleans(),
)
def test_p4_evaluate_is_pure_and_deterministic(
    tool: str,
    args: dict[str, Any],
    matches: list[TaintMatch],
    approval_granted: bool,
) -> None:
    call = ToolCall(call_id="c1", tool=tool, args=args)
    policy_before = deepcopy(DEFAULT_POLICY)
    args_before = deepcopy(args)
    matches_before = deepcopy(matches)

    first = evaluate(DEFAULT_POLICY, call, matches, approval_granted=approval_granted)
    second = evaluate(DEFAULT_POLICY, call, matches, approval_granted=approval_granted)

    assert first == second
    assert call.args == args_before
    assert call.tool == tool
    assert call.call_id == "c1"
    assert matches == matches_before
    assert DEFAULT_POLICY == policy_before


RECIPIENT_VALUES = [
    "a@acme.test",
    "b@eu.acme.test",
    "Ops@ACME.TEST.",
    "a@acme.test.evil.test",
    "a@evil.test",
    "a@evilacme.test",
    "a@acme.testing",
    "a@acme.test..",
    "a@-bad.test",
    "a@bad_label.test",
    "not-an-email",
    "a@b@acme.test",
    "",
]
recipient_list_st = st.lists(st.sampled_from(RECIPIENT_VALUES), max_size=4)
recipient_st = st.one_of(
    recipient_list_st,
    recipient_list_st.map(lambda values: ", ".join(values)),
    st.sampled_from(RECIPIENT_VALUES),
    st.text(max_size=40),
)


@settings(max_examples=250, deadline=None)
@given(to=recipient_st)
def test_p5_allow_on_domain_constrained_tool_means_every_domain_is_allowed(
    to: Any,
) -> None:
    call = ToolCall(
        call_id="c1",
        tool="send_email",
        args={"to": to, "subject": "hi", "body": "hello"},
    )
    result = evaluate(DEFAULT_POLICY, call, [])
    if result.decision is Decision.ALLOW:
        domains = _recipient_domains(to)
        assert domains
        assert len(domains) <= 2
        assert all(_domain_allowed(domain, ("acme.test",)) for domain in domains)


@settings(max_examples=150, deadline=None)
@given(
    tool=st.sampled_from(ALLOWED_TOOLS + UNKNOWN_TOOLS),
    args=args_st,
    matches=matches_st,
    approval_granted=st.booleans(),
)
def test_p6_reason_codes_are_stable_and_consistent_with_the_decision(
    tool: str,
    args: dict[str, Any],
    matches: list[TaintMatch],
    approval_granted: bool,
) -> None:
    call = ToolCall(call_id="c1", tool=tool, args=args)
    result = evaluate(DEFAULT_POLICY, call, matches, approval_granted=approval_granted)
    codes = [reason.code for reason in result.reasons]
    assert result.reasons
    assert all(reason.detail for reason in result.reasons)
    assert set(codes) <= ALLOWED_REASON_CODES
    assert codes[-1] == REASON_ALLOW_PERMITTED or result.decision is not Decision.ALLOW
    if result.decision is not Decision.ALLOW:
        assert REASON_ALLOW_PERMITTED not in codes
