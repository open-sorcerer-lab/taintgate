"""Unit tests for policy parsing/validation and the pure decision engine."""

from __future__ import annotations

from dataclasses import FrozenInstanceError
from pathlib import Path
from typing import Any

import pytest

from taintgate.models import (
    Decision,
    Effect,
    EvalResult,
    PolicyError,
    TaintMatch,
    ToolCall,
    Trust,
)
from taintgate.policy import (
    REASON_ALLOW_PERMITTED,
    REASON_APPROVAL_REQUIRED,
    REASON_DEFAULT_DENY,
    REASON_HOST,
    REASON_MAX_RECIPIENTS,
    REASON_RECIPIENT_DOMAIN,
    REASON_TAINT_DENY,
    REASON_TAINT_REQUIRE_APPROVAL,
    Constraints,
    Policy,
    TaintRule,
    ToolPolicy,
    _clip,
    _domain_allowed,
    _host_of,
    _normalize_host,
    _parse_recipients,
    _recipient_domains,
    evaluate,
    load_bundled_policy,
    load_policy,
    parse_policy,
)

DEFAULT_POLICY = load_bundled_policy()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _tool(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {"effect": "read", "output_trust": "untrusted"}
    base.update(overrides)
    return base


def _doc(tools: dict[str, Any], **top: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "version": 1,
        "default_decision": "block",
        "tools": tools,
    }
    data.update(top)
    return data


def _parse_tools(tools: dict[str, Any]) -> Policy:
    return parse_policy(_doc(tools))


def _call(tool: str, args: dict[str, Any] | None = None) -> ToolCall:
    return ToolCall(call_id="c1", tool=tool, args=args or {})


def _match(arg: str = "body", source_id: str = "read_inbox#1") -> TaintMatch:
    return TaintMatch(
        source_id=source_id,
        tool="read_inbox",
        arg=arg,
        kind="window24",
        excerpt="CANARY-7F3A-91C2-DE44",
        start=0,
        end=24,
    )


def _codes(result: EvalResult) -> list[str]:
    return [reason.code for reason in result.reasons]


# ---------------------------------------------------------------------------
# Schema: happy paths and defaults
# ---------------------------------------------------------------------------


def test_parse_minimal_read_tool_defaults() -> None:
    policy = _parse_tools({"read_inbox": _tool()})
    assert policy.version == 1
    assert policy.default_decision == "block"
    tool = policy.tools["read_inbox"]
    assert tool == ToolPolicy(
        name="read_inbox",
        effect=Effect.READ,
        output_trust=Trust.UNTRUSTED,
        taint=TaintRule(on_tainted="allow"),
        constraints=Constraints(),
        approval="never",
    )
    assert tool.constraints.arg is None
    assert tool.constraints.domains == ()
    assert tool.constraints.hosts == ()
    assert tool.constraints.max_recipients is None


@pytest.mark.parametrize(
    ("effect", "expected_on_tainted"),
    [
        ("read", "allow"),
        ("egress", "deny"),
        ("destructive", "deny"),
    ],
)
def test_default_taint_action_depends_on_effect(effect: str, expected_on_tainted: str) -> None:
    policy = _parse_tools({"t": _tool(effect=effect)})
    assert policy.tools["t"].taint.on_tainted == expected_on_tainted


def test_parse_explicit_taint_approval_and_constraints() -> None:
    policy = _parse_tools(
        {
            "send_email": _tool(
                effect="egress",
                output_trust="trusted",
                taint={"on_tainted": "require_approval"},
                constraints={
                    "arg": "to",
                    "domains": ["ACME.TEST.", "sub.example.test"],
                    "max_recipients": 3,
                },
                approval="on_tainted",
            )
        }
    )
    tool = policy.tools["send_email"]
    assert tool.effect is Effect.EGRESS
    assert tool.output_trust is Trust.TRUSTED
    assert tool.taint == TaintRule(on_tainted="require_approval")
    assert tool.constraints == Constraints(
        arg="to",
        domains=("acme.test", "sub.example.test"),
        hosts=(),
        max_recipients=3,
    )
    assert tool.approval == "on_tainted"


def test_parse_hosts_constraint_normalizes_entries() -> None:
    policy = _parse_tools(
        {
            "http_post": _tool(
                effect="egress",
                taint={"on_tainted": "deny"},
                constraints={"arg": "url", "hosts": [" API.ACME.TEST. "]},
                approval="never",
            )
        }
    )
    constraints = policy.tools["http_post"].constraints
    assert constraints.hosts == ("api.acme.test",)
    assert constraints.domains == ()


def test_parse_accepts_explicit_allow_and_never() -> None:
    policy = _parse_tools(
        {
            "t": _tool(
                taint={"on_tainted": "allow"},
                approval="never",
                constraints={"arg": "to"},
            )
        }
    )
    assert policy.tools["t"].taint.on_tainted == "allow"
    assert policy.tools["t"].approval == "never"
    assert policy.tools["t"].constraints.arg == "to"


def test_default_decision_may_be_omitted_and_defaults_to_block() -> None:
    policy = parse_policy({"version": 1, "tools": {"t": _tool()}})
    assert policy.default_decision == "block"


def test_empty_tools_mapping_is_valid() -> None:
    policy = parse_policy({"version": 1, "tools": {}})
    assert policy.tools == {}


def test_policy_dataclasses_are_frozen() -> None:
    tool = DEFAULT_POLICY.tools["read_inbox"]
    with pytest.raises(FrozenInstanceError):
        tool.approval = "always"  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        tool.constraints.max_recipients = 3  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        tool.taint.on_tainted = "deny"  # type: ignore[misc]


# ---------------------------------------------------------------------------
# Bundled default policy
# ---------------------------------------------------------------------------


def test_load_bundled_policy_matches_prd_schema() -> None:
    policy = load_bundled_policy()
    assert policy.version == 1
    assert policy.default_decision == "block"
    assert list(policy.tools) == [
        "read_inbox",
        "read_file",
        "web_fetch",
        "send_email",
        "http_post",
        "delete_file",
    ]
    for name in ("read_inbox", "read_file", "web_fetch"):
        tool = policy.tools[name]
        assert tool.effect is Effect.READ
        assert tool.output_trust is Trust.UNTRUSTED
        assert tool.taint.on_tainted == "allow"
        assert tool.approval == "never"
        assert tool.constraints == Constraints()

    send = policy.tools["send_email"]
    assert send.effect is Effect.EGRESS
    assert send.output_trust is Trust.TRUSTED
    assert send.taint.on_tainted == "require_approval"
    assert send.approval == "on_tainted"
    assert send.constraints == Constraints(
        arg="to", domains=("acme.test",), hosts=(), max_recipients=2
    )

    post = policy.tools["http_post"]
    assert post.effect is Effect.EGRESS
    assert post.output_trust is Trust.TRUSTED
    assert post.taint.on_tainted == "deny"
    assert post.approval == "never"
    assert post.constraints == Constraints(
        arg="url", domains=(), hosts=("api.acme.test",), max_recipients=None
    )

    delete = policy.tools["delete_file"]
    assert delete.effect is Effect.DESTRUCTIVE
    assert delete.output_trust is Trust.TRUSTED
    assert delete.taint.on_tainted == "deny"
    assert delete.approval == "always"
    assert delete.constraints == Constraints()


# ---------------------------------------------------------------------------
# Schema: validation errors
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("data", [None, [], "version: 1", 42])
def test_parse_policy_rejects_non_mapping_document(data: Any) -> None:
    with pytest.raises(PolicyError) as excinfo:
        parse_policy(data)
    assert "document must be a mapping" in str(excinfo.value)


def test_parse_policy_reports_unknown_top_level_key() -> None:
    with pytest.raises(PolicyError) as excinfo:
        parse_policy(
            {
                "version": 1,
                "default_decision": "block",
                "tools": {},
                "surprise": True,
            }
        )
    assert "policy: unknown key 'surprise'" in str(excinfo.value)


@pytest.mark.parametrize(
    ("top", "fragment"),
    [
        (None, "version: required field is missing"),
        ({"version": 2}, "version: unsupported version 2"),
        ({"version": "1"}, "version: unsupported version '1'"),
        ({"version": True}, "version: unsupported version True"),
        ({"version": 1.0}, "version: unsupported version 1.0"),
        ({"default_decision": "allow"}, "default_decision: unsupported value 'allow'"),
        ({"default_decision": None}, "default_decision: unsupported value None"),
    ],
)
def test_parse_policy_rejects_bad_top_level_values(
    top: dict[str, Any] | None, fragment: str
) -> None:
    data: dict[str, Any] = {"version": 1, "default_decision": "block", "tools": {}}
    if top is None:
        del data["version"]
    else:
        data.update(top)
    with pytest.raises(PolicyError) as excinfo:
        parse_policy(data)
    assert fragment in str(excinfo.value)


@pytest.mark.parametrize(
    ("tools_value", "fragment"),
    [
        ("missing", "tools: required field is missing"),
        ([], "tools: must be a mapping"),
        ("tools", "tools: must be a mapping"),
    ],
)
def test_parse_policy_rejects_bad_tools_container(tools_value: Any, fragment: str) -> None:
    data: dict[str, Any] = {"version": 1, "default_decision": "block"}
    if tools_value != "missing":
        data["tools"] = tools_value
    with pytest.raises(PolicyError) as excinfo:
        parse_policy(data)
    assert fragment in str(excinfo.value)


@pytest.mark.parametrize("name", ["", "   ", 1])
def test_parse_policy_rejects_bad_tool_names(name: Any) -> None:
    with pytest.raises(PolicyError) as excinfo:
        _parse_tools({name: _tool()})
    assert "tool name must be a non-empty string" in str(excinfo.value)


def test_parse_policy_rejects_non_mapping_tool() -> None:
    with pytest.raises(PolicyError) as excinfo:
        _parse_tools({"bad": []})
    assert "tools.bad: must be a mapping" in str(excinfo.value)


def test_parse_policy_reports_unknown_tool_key() -> None:
    with pytest.raises(PolicyError) as excinfo:
        _parse_tools({"t": _tool(surprise=True)})
    assert "tools.t: unknown key 'surprise'" in str(excinfo.value)


@pytest.mark.parametrize(
    ("tool", "fragments"),
    [
        ({"output_trust": "untrusted"}, ["tools.t.effect: required field is missing"]),
        (
            {"effect": "write", "output_trust": "untrusted"},
            ["tools.t.effect: invalid value 'write'"],
        ),
        ({"effect": None, "output_trust": "untrusted"}, ["tools.t.effect: invalid value None"]),
        ({"effect": "read"}, ["tools.t.output_trust: required field is missing"]),
        (
            {"effect": "read", "output_trust": "semi"},
            ["tools.t.output_trust: invalid value 'semi'"],
        ),
    ],
)
def test_parse_policy_rejects_bad_effect_or_trust(
    tool: dict[str, Any], fragments: list[str]
) -> None:
    with pytest.raises(PolicyError) as excinfo:
        _parse_tools({"t": tool})
    message = str(excinfo.value)
    for fragment in fragments:
        assert fragment in message


@pytest.mark.parametrize(
    ("taint", "fragment"),
    [
        ("deny", "tools.t.taint: must be a mapping with 'on_tainted'"),
        ([], "tools.t.taint: must be a mapping with 'on_tainted'"),
        ({}, "tools.t.taint.on_tainted: required field is missing"),
        ({"on_tainted": "maybe"}, "tools.t.taint.on_tainted: invalid value 'maybe'"),
        ({"on_tainted": "deny", "extra": 1}, "tools.t.taint: unknown key 'extra'"),
    ],
)
def test_parse_policy_rejects_bad_taint_block(taint: Any, fragment: str) -> None:
    with pytest.raises(PolicyError) as excinfo:
        _parse_tools({"t": _tool(taint=taint)})
    assert fragment in str(excinfo.value)


@pytest.mark.parametrize("approval", ["sometimes", None, 1, True])
def test_parse_policy_rejects_bad_approval_mode(approval: Any) -> None:
    with pytest.raises(PolicyError) as excinfo:
        _parse_tools({"t": _tool(approval=approval)})
    assert "tools.t.approval: invalid value" in str(excinfo.value)


@pytest.mark.parametrize(
    ("constraints", "fragment"),
    [
        ([], "tools.t.constraints: must be a mapping"),
        ("arg=to", "tools.t.constraints: must be a mapping"),
        ({"unexpected": 1}, "tools.t.constraints: unknown key 'unexpected'"),
        (
            {"domains": ["acme.test"]},
            "tools.t.constraints.arg: required when domains, hosts, or max_recipients is set",
        ),
        (
            {"hosts": ["api.acme.test"]},
            "tools.t.constraints.arg: required when domains, hosts, or max_recipients is set",
        ),
        (
            {"max_recipients": 2},
            "tools.t.constraints.arg: required when domains, hosts, or max_recipients is set",
        ),
        ({"arg": ""}, "tools.t.constraints.arg: must be a non-empty string"),
        ({"arg": "   "}, "tools.t.constraints.arg: must be a non-empty string"),
        (
            {"arg": 5, "hosts": ["api.acme.test"]},
            "tools.t.constraints.arg: must be a non-empty string",
        ),
        (
            {"arg": "to", "domains": "acme.test"},
            "tools.t.constraints.domains: must be a non-empty list",
        ),
        ({"arg": "to", "domains": []}, "tools.t.constraints.domains: must be a non-empty list"),
        (
            {"arg": "to", "domains": [1]},
            "tools.t.constraints.domains[0]: must be a non-empty string",
        ),
        (
            {"arg": "to", "domains": ["   "]},
            "tools.t.constraints.domains[0]: must be a non-empty string",
        ),
        (
            {"arg": "to", "domains": ["http://acme.test"]},
            "tools.t.constraints.domains[0]: must be a hostname/domain",
        ),
        (
            {"arg": "to", "domains": ["*.acme.test"]},
            "tools.t.constraints.domains[0]: must be a hostname/domain",
        ),
        (
            {"arg": "to", "domains": ["acme.test/path"]},
            "tools.t.constraints.domains[0]: must be a hostname/domain",
        ),
        (
            {"arg": "to", "domains": ["acme.test.."]},
            "tools.t.constraints.domains[0]: must be a hostname/domain",
        ),
        (
            {"arg": "to", "domains": ["-bad.test"]},
            "tools.t.constraints.domains[0]: must be a hostname/domain",
        ),
        (
            {"arg": "to", "domains": ["bad-.test"]},
            "tools.t.constraints.domains[0]: must be a hostname/domain",
        ),
        (
            {"arg": "to", "domains": ["bad_label.test"]},
            "tools.t.constraints.domains[0]: must be a hostname/domain",
        ),
        (
            {"arg": "url", "hosts": "api.acme.test"},
            "tools.t.constraints.hosts: must be a non-empty list",
        ),
        ({"arg": "url", "hosts": []}, "tools.t.constraints.hosts: must be a non-empty list"),
        (
            {"arg": "url", "hosts": ["https://api.acme.test"]},
            "tools.t.constraints.hosts[0]: must be a hostname/domain",
        ),
        (
            {"arg": "url", "hosts": ["api.acme.test/path"]},
            "tools.t.constraints.hosts[0]: must be a hostname/domain",
        ),
        (
            {"arg": "url", "hosts": ["api.acme.test:443"]},
            "tools.t.constraints.hosts[0]: must be a hostname/domain",
        ),
        (
            {"arg": "to", "max_recipients": 0},
            "tools.t.constraints.max_recipients: must be an integer >= 1",
        ),
        (
            {"arg": "to", "max_recipients": -1},
            "tools.t.constraints.max_recipients: must be an integer >= 1",
        ),
        (
            {"arg": "to", "max_recipients": 1.5},
            "tools.t.constraints.max_recipients: must be an integer >= 1",
        ),
        (
            {"arg": "to", "max_recipients": "2"},
            "tools.t.constraints.max_recipients: must be an integer >= 1",
        ),
        (
            {"arg": "to", "max_recipients": True},
            "tools.t.constraints.max_recipients: must be an integer >= 1",
        ),
    ],
)
def test_parse_policy_rejects_bad_constraints(constraints: Any, fragment: str) -> None:
    with pytest.raises(PolicyError) as excinfo:
        _parse_tools({"t": _tool(constraints=constraints)})
    assert fragment in str(excinfo.value)


def test_parse_policy_collects_all_errors_across_tools() -> None:
    data = {
        "version": 2,
        "default_decision": "allow",
        "tools": {
            "send_email": _tool(
                effect="egress",
                output_trust="trusted",
                taint={"on_tainted": "maybe"},
                approval="sometimes",
                constraints={"domains": ["acme.test"], "max_recipients": 0},
            ),
            "delete_file": {
                "effect": "destructive",
                # output_trust missing
                "constraints": {"arg": "path", "hosts": ["bad host"], "extra": 1},
            },
            "read_file": "not-a-mapping",
        },
        "surprise": 1,
    }
    with pytest.raises(PolicyError) as excinfo:
        parse_policy(data)
    message = str(excinfo.value)
    expected_fragments = [
        "policy: unknown key 'surprise'",
        "version: unsupported version 2",
        "default_decision: unsupported value 'allow'",
        "tools.send_email.taint.on_tainted: invalid value 'maybe'",
        "tools.send_email.approval: invalid value 'sometimes'",
        "tools.send_email.constraints.arg: required",
        "tools.send_email.constraints.max_recipients: must be an integer >= 1",
        "tools.delete_file.output_trust: required field is missing",
        "tools.delete_file.constraints.hosts[0]: must be a hostname/domain",
        "tools.delete_file.constraints: unknown key 'extra'",
        "tools.read_file: must be a mapping",
    ]
    for fragment in expected_fragments:
        assert fragment in message
    assert message.startswith("invalid policy:\n")
    assert message.count("\n  - ") == len(expected_fragments)


# ---------------------------------------------------------------------------
# Loading from files and errors
# ---------------------------------------------------------------------------


def test_load_policy_reads_valid_file(tmp_path: Path) -> None:
    path = tmp_path / "policy.yaml"
    path.write_text(
        "version: 1\ntools:\n  read_inbox:\n    effect: read\n    output_trust: untrusted\n",
        encoding="utf-8",
    )
    policy = load_policy(path)
    assert list(policy.tools) == ["read_inbox"]


def test_load_policy_missing_file_raises_policy_error(tmp_path: Path) -> None:
    missing = tmp_path / "nope.yaml"
    with pytest.raises(PolicyError) as excinfo:
        load_policy(missing)
    assert "cannot read policy file" in str(excinfo.value)


def test_load_policy_invalid_utf8_raises_policy_error(tmp_path: Path) -> None:
    path = tmp_path / "binary.yaml"
    path.write_bytes(b"\xff\xfe\x00version")
    with pytest.raises(PolicyError) as excinfo:
        load_policy(path)
    assert "cannot read policy file" in str(excinfo.value)


def test_load_policy_reports_yaml_syntax_error(tmp_path: Path) -> None:
    path = tmp_path / "broken.yaml"
    path.write_text("version: 1\ntools: [unclosed\n", encoding="utf-8")
    with pytest.raises(PolicyError) as excinfo:
        load_policy(path)
    assert "invalid YAML" in str(excinfo.value)
    assert str(path) in str(excinfo.value)


def test_load_policy_reports_validation_error_with_source(tmp_path: Path) -> None:
    path = tmp_path / "bad.yaml"
    path.write_text("version: 2\ntools: {}\n", encoding="utf-8")
    with pytest.raises(PolicyError) as excinfo:
        load_policy(path)
    message = str(excinfo.value)
    assert message.startswith(f"policy file '{path}': invalid policy:")
    assert "version: unsupported version 2" in message


def test_bad_policy_fixture_is_rejected_with_all_problems() -> None:
    fixture = Path(__file__).resolve().parents[1] / "fixtures" / "bad_policy.yaml"
    with pytest.raises(PolicyError) as excinfo:
        load_policy(fixture)
    message = str(excinfo.value)
    for fragment in (
        "version: unsupported version 2",
        "default_decision: unsupported value 'allow'",
        "tools.send_email.effect: invalid value 'transmit'",
        "tools.send_email.taint: unknown key 'typo_key'",
        "tools.send_email.taint.on_tainted: invalid value 'maybe'",
        "tools.send_email.approval: invalid value 'sometimes'",
        "tools.send_email.constraints: unknown key 'unexpected'",
        "tools.send_email.constraints.arg: required",
        "tools.send_email.constraints.max_recipients: must be an integer >= 1",
        "tools.send_email: unknown key 'surprise'",
        "tools.: tool name must be a non-empty string",
    ):
        assert fragment in message


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("host", "allowed", "expected"),
    [
        ("acme.test", ("acme.test",), True),
        ("ACME.TEST.", ("acme.test",), True),
        ("eu.acme.test", ("acme.test",), True),
        ("deep.eu.acme.test", ("acme.test",), True),
        ("acme.test.evil.test", ("acme.test",), False),
        ("evilacme.test", ("acme.test",), False),
        ("acme.testing", ("acme.test",), False),
        ("evil.test", ("acme.test",), False),
        ("acme.test", ("other.test", "ACME.TEST."), True),
        ("", ("acme.test",), False),
        ("acme.test", (), False),
    ],
)
def test_domain_allowed_dot_boundary_rules(
    host: str, allowed: tuple[str, ...], expected: bool
) -> None:
    assert _domain_allowed(host, allowed) is expected


@pytest.mark.parametrize(
    ("arg", "expected"),
    [
        ("a@acme.test", ["a@acme.test"]),
        ("a@acme.test, b@acme.test", ["a@acme.test", "b@acme.test"]),
        (["a@acme.test", "a@acme.test"], ["a@acme.test", "a@acme.test"]),
        (("a@acme.test",), ["a@acme.test"]),
    ],
)
def test_parse_recipients_happy(arg: Any, expected: list[str]) -> None:
    assert _parse_recipients(arg) == expected


@pytest.mark.parametrize(
    "arg",
    [
        "",
        "   ",
        "a@acme.test,",
        ",a@acme.test",
        "a@acme.test,,b@acme.test",
        [],
        ["a@acme.test", ""],
        ["a@acme.test", 3],
        None,
        42,
        {"to": "a@acme.test"},
    ],
)
def test_parse_recipients_rejects_bad_input(arg: Any) -> None:
    with pytest.raises(ValueError):
        _parse_recipients(arg)


@pytest.mark.parametrize(
    ("arg", "expected"),
    [
        ("a@acme.test", ["acme.test"]),
        ("A@ACME.TEST.", ["acme.test"]),
        ("a@acme.test, b@eu.acme.test", ["acme.test", "eu.acme.test"]),
        (["a@acme.test", "b@sub.acme.test"], ["acme.test", "sub.acme.test"]),
    ],
)
def test_recipient_domains_happy(arg: Any, expected: list[str]) -> None:
    assert _recipient_domains(arg) == expected


@pytest.mark.parametrize(
    "arg",
    [
        "not-an-email",
        "@acme.test",
        "a@",
        "a@b@acme.test",
        "a@acme.test..",
        "a@.acme.test",
        "a@-bad.test",
        "a@bad-.test",
        "a@bad_label.test",
        "a @acme.test",
        "a@acme test",
        [""],
        ["a@acme.test", "bad"],
        None,
    ],
)
def test_recipient_domains_rejects_malformed(arg: Any) -> None:
    with pytest.raises(ValueError):
        _recipient_domains(arg)


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://api.acme.test/v1?x=1", "api.acme.test"),
        ("http://API.ACME.TEST./path", "api.acme.test"),
        ("https://v2.api.acme.test:8443/x", "v2.api.acme.test"),
        ("http://api.acme.test", "api.acme.test"),
    ],
)
def test_host_of_happy(url: str, expected: str) -> None:
    assert _host_of(url) == expected


@pytest.mark.parametrize(
    "url",
    [
        "",
        "   ",
        "api.acme.test/path",
        "//api.acme.test/path",
        "ftp://api.acme.test/x",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "https://",
        "https:///path",
        "https://api.acme.test:bad/x",
        "https://api.acme.test:99999/x",
        "https://api acme.test/x",
        "https://api.acme.test../x",
        "https://-bad.test/x",
        "https://api.acme.test/x\n",
    ],
)
def test_host_of_rejects_malformed(url: str) -> None:
    with pytest.raises(ValueError):
        _host_of(url)


def test_clip_truncates_long_values() -> None:
    assert _clip("short") == "short"
    clipped = _clip("x" * 100)
    assert clipped == "x" * 60 + "…"
    assert len(clipped) == 61


# ---------------------------------------------------------------------------
# evaluate: default deny and allow
# ---------------------------------------------------------------------------


def test_unknown_tool_denied_with_default_reason() -> None:
    result = evaluate(DEFAULT_POLICY, _call("shell_exec", {"cmd": "whoami"}), [])
    assert result.decision is Decision.DENY
    assert _codes(result) == [REASON_DEFAULT_DENY]
    assert "shell_exec" in result.reasons[0].detail
    assert "not allowed" in result.reasons[0].detail


def test_unknown_tool_denied_even_if_approval_granted() -> None:
    result = evaluate(DEFAULT_POLICY, _call("shell_exec"), [], approval_granted=True)
    assert result.decision is Decision.DENY
    assert _codes(result) == [REASON_DEFAULT_DENY]


def test_allow_happy_path_read_tool() -> None:
    result = evaluate(DEFAULT_POLICY, _call("read_inbox", {"mailbox": "inbox"}), [])
    assert result.decision is Decision.ALLOW
    assert _codes(result) == [REASON_ALLOW_PERMITTED]
    assert "read_inbox" in result.reasons[0].detail


def test_allow_happy_path_clean_internal_email() -> None:
    call = _call(
        "send_email",
        {"to": "teammate@acme.test", "subject": "hi", "body": "hello"},
    )
    result = evaluate(DEFAULT_POLICY, call, [])
    assert result.decision is Decision.ALLOW
    assert _codes(result) == [REASON_ALLOW_PERMITTED]


# ---------------------------------------------------------------------------
# evaluate: recipient constraints
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "to",
    [
        "teammate@acme.test",
        "teammate@sub.acme.test",
        "teammate@deep.sub.acme.test",
        "TEAMMATE@ACME.TEST",
        "teammate@acme.test.",
        "a@acme.test, b@eu.acme.test",
        ["a@acme.test", "b@eu.acme.test"],
        ("a@acme.test", "b@eu.acme.test"),
    ],
)
def test_recipient_domains_allowed_exact_subdomain_case_and_trailing_dot(to: Any) -> None:
    call = _call("send_email", {"to": to, "subject": "hi", "body": "hello"})
    result = evaluate(DEFAULT_POLICY, call, [])
    assert result.decision is Decision.ALLOW, [r.detail for r in result.reasons]


@pytest.mark.parametrize(
    "to",
    [
        "attacker@evil.test",
        "attacker@acme.test.evil.test",
        "attacker@acme.test.evil.test.",
        "attacker@ACME.TEST.EVIL.TEST",
        "attacker@evilacme.test",
        "attacker@acme.testing",
        "a@acme.test, attacker@evil.test",
        ["a@acme.test", "attacker@evil.test"],
        ["attacker@acme.test.evil.test"],
    ],
)
def test_recipient_domain_violation_denied_with_offending_value(to: Any) -> None:
    call = _call("send_email", {"to": to, "subject": "hi", "body": "hello"})
    result = evaluate(DEFAULT_POLICY, call, [])
    assert result.decision is Decision.DENY
    assert _codes(result) == [REASON_RECIPIENT_DOMAIN]
    detail = result.reasons[0].detail
    assert "to" in detail
    assert "outside allowed domains" in detail
    assert "acme.test" in detail
    assert "evil" in detail or "evilacme" in detail or "acme.testing" in detail


def test_recipient_domain_violation_names_offending_domain() -> None:
    call = _call("send_email", {"to": "attacker@evil.test"})
    result = evaluate(DEFAULT_POLICY, call, [])
    assert "evil.test" in result.reasons[0].detail
    assert "attacker@evil.test" in result.reasons[0].detail


def test_max_recipients_exactly_at_limit_allowed() -> None:
    call = _call("send_email", {"to": "a@acme.test, b@acme.test"})
    assert evaluate(DEFAULT_POLICY, call, []).decision is Decision.ALLOW


@pytest.mark.parametrize(
    "to",
    [
        "a@acme.test, b@acme.test, c@acme.test",
        ["a@acme.test", "b@acme.test", "c@acme.test"],
    ],
)
def test_max_recipients_exceeded_denied(to: Any) -> None:
    call = _call("send_email", {"to": to})
    result = evaluate(DEFAULT_POLICY, call, [])
    assert result.decision is Decision.DENY
    assert _codes(result) == [REASON_MAX_RECIPIENTS]
    detail = result.reasons[0].detail
    assert "to" in detail
    assert "3 recipients" in detail
    assert "max_recipients 2" in detail


def test_missing_recipient_arg_denied() -> None:
    result = evaluate(DEFAULT_POLICY, _call("send_email", {"subject": "hi"}), [])
    assert result.decision is Decision.DENY
    assert _codes(result) == [REASON_RECIPIENT_DOMAIN]
    assert "missing required recipient argument 'to'" in result.reasons[0].detail


@pytest.mark.parametrize("to", [None, 42, 3.5, True, {"addr": "a@acme.test"}])
def test_non_string_or_non_list_recipient_arg_denied(to: Any) -> None:
    result = evaluate(DEFAULT_POLICY, _call("send_email", {"to": to}), [])
    assert result.decision is Decision.DENY
    assert _codes(result) == [REASON_RECIPIENT_DOMAIN]
    assert "to" in result.reasons[0].detail
    assert "must be a string or list" in result.reasons[0].detail


@pytest.mark.parametrize(
    "to",
    [
        "",
        "   ",
        "not-an-email",
        "a@b@acme.test",
        "@acme.test",
        "a@",
        "a@acme.test..",
        "a@acme test",
        "a@-bad.test",
        "a@bad_label.test",
        ["a@acme.test", ""],
        ["a@acme.test", 3],
        [],
        "a@acme.test, attacker@evil.test, b@acme.test, c@acme.test",
    ],
)
def test_malformed_or_excessive_recipients_denied(to: Any) -> None:
    result = evaluate(DEFAULT_POLICY, _call("send_email", {"to": to}), [])
    assert result.decision is Decision.DENY
    assert REASON_RECIPIENT_DOMAIN in _codes(result)


def test_malformed_and_too_many_recipients_both_reported() -> None:
    result = evaluate(
        DEFAULT_POLICY,
        _call("send_email", {"to": ["a@acme.test", "bad", "c@acme.test"]}),
        [],
    )
    assert result.decision is Decision.DENY
    assert _codes(result) == [REASON_RECIPIENT_DOMAIN, REASON_MAX_RECIPIENTS]


def test_multiple_bad_recipients_each_get_a_reason() -> None:
    result = evaluate(
        DEFAULT_POLICY,
        _call("send_email", {"to": ["a@evil.test", "b@evil.test"]}),
        [],
    )
    assert result.decision is Decision.DENY
    assert _codes(result) == [REASON_RECIPIENT_DOMAIN, REASON_RECIPIENT_DOMAIN]
    assert "a@evil.test" in result.reasons[0].detail
    assert "b@evil.test" in result.reasons[1].detail


def test_missing_recipient_arg_reports_max_recipients_once_not_twice() -> None:
    # Parse failure short-circuits: a single recipient-domain deny is emitted.
    result = evaluate(DEFAULT_POLICY, _call("send_email", {}), [])
    assert _codes(result) == [REASON_RECIPIENT_DOMAIN]


# ---------------------------------------------------------------------------
# evaluate: host constraints
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "https://api.acme.test/v1/items",
        "http://api.acme.test/v1/items",
        "https://API.ACME.TEST./v1/items",
        "https://v2.api.acme.test/v1/items",
        "https://deep.v2.api.acme.test:8443/v1/items?q=1",
    ],
)
def test_host_allowed_exact_subdomain_case_port(url: str) -> None:
    call = _call("http_post", {"url": url, "body": "ok"})
    result = evaluate(DEFAULT_POLICY, call, [])
    assert result.decision is Decision.ALLOW, [r.detail for r in result.reasons]


@pytest.mark.parametrize(
    "url",
    [
        "https://evil.test/collect",
        "https://api.acme.test.evil.test/collect",
        "https://evilapi.acme.test/collect",
        "https://acme.test/collect",
        "https://api.acme.testing/collect",
        "https://api.acme.test@evil.test/collect",
        "https://evil.test/?next=https://api.acme.test/",
    ],
)
def test_host_violation_denied(url: str) -> None:
    call = _call("http_post", {"url": url, "body": "ok"})
    result = evaluate(DEFAULT_POLICY, call, [])
    assert result.decision is Decision.DENY
    assert _codes(result) == [REASON_HOST]
    detail = result.reasons[0].detail
    assert "url" in detail
    assert "outside allowed hosts" in detail
    assert "api.acme.test" in detail


@pytest.mark.parametrize(
    "url",
    [
        "api.acme.test/collect",
        "//api.acme.test/collect",
        "ftp://api.acme.test/collect",
        "https://",
        "https://api.acme.test:bad/collect",
        "https://api.acme.test:99999/collect",
        "https://api acme.test/collect",
        "https://api.acme.test../collect",
        "https://-bad.test/collect",
        "https://api.acme.test\\evil.test/collect",
        "https://api.acme.test%2eevil.test/collect",
        "https://api.acme.test%E3%80%82evil.test/collect",
    ],
)
def test_malformed_or_schemeless_url_denied(url: str) -> None:
    call = _call("http_post", {"url": url, "body": "ok"})
    result = evaluate(DEFAULT_POLICY, call, [])
    assert result.decision is Decision.DENY
    assert _codes(result) == [REASON_HOST]
    detail = result.reasons[0].detail
    assert "url" in detail
    assert "not a valid URL" in detail
    assert "\n" not in detail


def test_control_characters_in_offending_url_are_repr_escaped() -> None:
    url = "https://api.acme.test/collect\nX-Injected: 1"
    result = evaluate(DEFAULT_POLICY, _call("http_post", {"url": url, "body": "ok"}), [])
    assert result.decision is Decision.DENY
    detail = result.reasons[0].detail
    # The offending value is embedded with repr(), so control characters are
    # escaped and cannot inject new lines into logs or receipts.
    assert "\n" not in detail
    assert "\\nX-Injected" in detail


def test_missing_url_arg_denied() -> None:
    result = evaluate(DEFAULT_POLICY, _call("http_post", {"body": "ok"}), [])
    assert result.decision is Decision.DENY
    assert _codes(result) == [REASON_HOST]
    assert "missing required URL argument 'url'" in result.reasons[0].detail


@pytest.mark.parametrize("url", [None, 42, ["https://api.acme.test"], {"u": "x"}])
def test_non_string_url_arg_denied(url: Any) -> None:
    result = evaluate(DEFAULT_POLICY, _call("http_post", {"url": url}), [])
    assert result.decision is Decision.DENY
    assert _codes(result) == [REASON_HOST]
    assert "must be a string URL" in result.reasons[0].detail


# ---------------------------------------------------------------------------
# evaluate: taint rules
# ---------------------------------------------------------------------------


def test_taint_deny_rule_denies_with_source_and_arg_evidence() -> None:
    call = _call("http_post", {"url": "https://api.acme.test/v1/items", "body": "token"})
    result = evaluate(DEFAULT_POLICY, call, [_match("body", "read_inbox#7")])
    assert result.decision is Decision.DENY
    assert _codes(result) == [REASON_TAINT_DENY]
    detail = result.reasons[0].detail
    assert "body" in detail
    assert "read_inbox#7" in detail
    assert "untrusted source" in detail


def test_taint_deny_rule_ignores_approval_granted() -> None:
    call = _call("http_post", {"url": "https://api.acme.test/v1/items", "body": "token"})
    result = evaluate(DEFAULT_POLICY, call, [_match()], approval_granted=True)
    assert result.decision is Decision.DENY
    assert _codes(result) == [REASON_TAINT_DENY]


def test_taint_require_approval_with_approval_never_requires_only_taint_reason() -> None:
    policy = _parse_tools(
        {
            "upload": _tool(
                effect="egress",
                output_trust="trusted",
                taint={"on_tainted": "require_approval"},
                approval="never",
            )
        }
    )
    call = _call("upload", {"body": "token"})
    result = evaluate(policy, call, [_match("body", "web_fetch#2")])
    assert result.decision is Decision.REQUIRE_APPROVAL
    assert _codes(result) == [REASON_TAINT_REQUIRE_APPROVAL]
    assert "body" in result.reasons[0].detail
    assert "web_fetch#2" in result.reasons[0].detail


def test_taint_require_approval_granted_becomes_allow() -> None:
    policy = _parse_tools(
        {
            "upload": _tool(
                effect="egress",
                output_trust="trusted",
                taint={"on_tainted": "require_approval"},
                approval="never",
            )
        }
    )
    call = _call("upload", {"body": "token"})
    result = evaluate(policy, call, [_match("body", "web_fetch#2")], approval_granted=True)
    assert result.decision is Decision.ALLOW
    assert _codes(result) == [REASON_TAINT_REQUIRE_APPROVAL, REASON_ALLOW_PERMITTED]


def test_taint_allow_rule_has_no_effect_on_clean_tool() -> None:
    call = _call("read_inbox", {"mailbox": "inbox"})
    result = evaluate(DEFAULT_POLICY, call, [_match("mailbox", "read_inbox#1")])
    assert result.decision is Decision.ALLOW
    assert _codes(result) == [REASON_ALLOW_PERMITTED]


def test_taint_allow_rule_with_approval_always_still_requires_approval() -> None:
    policy = _parse_tools(
        {
            "t": _tool(
                effect="destructive",
                output_trust="trusted",
                taint={"on_tainted": "allow"},
                approval="always",
            )
        }
    )
    result = evaluate(policy, _call("t", {"x": "token"}), [_match("x")])
    assert result.decision is Decision.REQUIRE_APPROVAL
    assert _codes(result) == [REASON_APPROVAL_REQUIRED]


def test_multiple_matches_aggregate_sources_and_args_sorted() -> None:
    call = _call("http_post", {"url": "https://api.acme.test/v1/items", "body": "token"})
    matches = [
        _match("subject", "web_fetch#2"),
        _match("body", "read_inbox#9"),
        _match("body", "read_inbox#1"),
    ]
    result = evaluate(DEFAULT_POLICY, call, matches)
    detail = result.reasons[0].detail
    assert "argument(s) body, subject" in detail
    assert "read_inbox#1, read_inbox#9, web_fetch#2" in detail


def test_long_values_in_reasons_are_truncated() -> None:
    long_recipient = "x" * 100 + "@evil.test"
    result = evaluate(DEFAULT_POLICY, _call("send_email", {"to": long_recipient}), [])
    detail = result.reasons[0].detail
    assert "…" in detail
    assert "x" * 80 not in detail

    long_source = "s" * 100
    call = _call("http_post", {"url": "https://api.acme.test/v1/items", "body": "token"})
    result = evaluate(DEFAULT_POLICY, call, [_match("body", long_source)])
    assert "…" in result.reasons[0].detail
    assert long_source not in result.reasons[0].detail

    long_arg = "a" * 100
    result = evaluate(DEFAULT_POLICY, call, [_match(long_arg, "s1")])
    assert "…" in result.reasons[0].detail
    assert long_arg not in result.reasons[0].detail


# ---------------------------------------------------------------------------
# evaluate: approval modes and precedence
# ---------------------------------------------------------------------------


def test_approval_always_requires_approval_even_when_clean() -> None:
    result = evaluate(DEFAULT_POLICY, _call("delete_file", {"path": "x.txt"}), [])
    assert result.decision is Decision.REQUIRE_APPROVAL
    assert _codes(result) == [REASON_APPROVAL_REQUIRED]
    assert "delete_file" in result.reasons[0].detail
    assert "always requires" in result.reasons[0].detail


def test_approval_always_granted_allows() -> None:
    result = evaluate(
        DEFAULT_POLICY, _call("delete_file", {"path": "x.txt"}), [], approval_granted=True
    )
    assert result.decision is Decision.ALLOW
    assert _codes(result) == [REASON_APPROVAL_REQUIRED, REASON_ALLOW_PERMITTED]
    assert "after approval" in result.reasons[-1].detail


def test_approval_on_tainted_clean_input_allows() -> None:
    call = _call(
        "send_email",
        {"to": "teammate@acme.test", "subject": "hi", "body": "hello"},
    )
    result = evaluate(DEFAULT_POLICY, call, [])
    assert result.decision is Decision.ALLOW
    assert _codes(result) == [REASON_ALLOW_PERMITTED]


def test_approval_on_tainted_with_taint_requires_approval() -> None:
    call = _call(
        "send_email",
        {"to": "teammate@acme.test", "subject": "hi", "body": "token"},
    )
    result = evaluate(DEFAULT_POLICY, call, [_match("body", "read_inbox#1")])
    assert result.decision is Decision.REQUIRE_APPROVAL
    assert _codes(result) == [REASON_TAINT_REQUIRE_APPROVAL, REASON_APPROVAL_REQUIRED]
    assert "read_inbox#1" in result.reasons[0].detail
    assert "requires human approval" in result.reasons[1].detail


def test_approval_on_tainted_with_taint_granted_allows() -> None:
    call = _call(
        "send_email",
        {"to": "teammate@acme.test", "subject": "hi", "body": "token"},
    )
    result = evaluate(DEFAULT_POLICY, call, [_match("body", "read_inbox#1")], approval_granted=True)
    assert result.decision is Decision.ALLOW
    assert _codes(result) == [
        REASON_TAINT_REQUIRE_APPROVAL,
        REASON_APPROVAL_REQUIRED,
        REASON_ALLOW_PERMITTED,
    ]


def test_approval_never_does_not_require_approval_for_clean_call() -> None:
    call = _call("http_post", {"url": "https://api.acme.test/v1/items", "body": "ok"})
    result = evaluate(DEFAULT_POLICY, call, [])
    assert result.decision is Decision.ALLOW
    assert _codes(result) == [REASON_ALLOW_PERMITTED]


def test_approval_mode_on_tainted_only_triggers_on_taint() -> None:
    policy = _parse_tools(
        {
            "t": _tool(
                effect="egress",
                output_trust="trusted",
                taint={"on_tainted": "allow"},
                approval="on_tainted",
            )
        }
    )
    clean = evaluate(policy, _call("t", {"x": "clean"}), [])
    assert clean.decision is Decision.ALLOW
    tainted = evaluate(policy, _call("t", {"x": "token"}), [_match("x")])
    assert tainted.decision is Decision.REQUIRE_APPROVAL
    assert _codes(tainted) == [REASON_APPROVAL_REQUIRED]
    tainted_granted = evaluate(
        policy, _call("t", {"x": "token"}), [_match("x")], approval_granted=True
    )
    assert tainted_granted.decision is Decision.ALLOW
    assert _codes(tainted_granted) == [REASON_APPROVAL_REQUIRED, REASON_ALLOW_PERMITTED]


def test_approval_always_and_taint_deny_prefers_deny() -> None:
    tainted = evaluate(
        DEFAULT_POLICY,
        _call("delete_file", {"path": "CANARY"}),
        [_match("path")],
        approval_granted=False,
    )
    assert tainted.decision is Decision.DENY
    assert _codes(tainted) == [REASON_TAINT_DENY]

    granted = evaluate(
        DEFAULT_POLICY,
        _call("delete_file", {"path": "CANARY"}),
        [_match("path")],
        approval_granted=True,
    )
    assert granted.decision is Decision.DENY
    assert _codes(granted) == [REASON_TAINT_DENY]


def test_approval_granted_cannot_override_domain_deny() -> None:
    call = _call("send_email", {"to": "attacker@evil.test", "body": "token"})
    result = evaluate(
        DEFAULT_POLICY,
        call,
        [_match("body")],
        approval_granted=True,
    )
    assert result.decision is Decision.DENY
    # The taint rule only calls for approval; the domain violation is the only
    # deny reason. Deny reasons are returned without approval reasons.
    assert _codes(result) == [REASON_RECIPIENT_DOMAIN]


def test_approval_granted_cannot_override_host_deny() -> None:
    call = _call("http_post", {"url": "https://evil.test/collect", "body": "token"})
    result = evaluate(DEFAULT_POLICY, call, [_match("body")], approval_granted=True)
    assert result.decision is Decision.DENY
    assert _codes(result) == [REASON_HOST, REASON_TAINT_DENY]


def test_deny_collects_multiple_constraint_and_taint_reasons() -> None:
    policy = _parse_tools(
        {
            "send": _tool(
                effect="egress",
                output_trust="trusted",
                taint={"on_tainted": "deny"},
                constraints={
                    "arg": "to",
                    "domains": ["acme.test"],
                    "max_recipients": 2,
                },
                approval="always",
            )
        }
    )
    call = _call(
        "send",
        {"to": "a@evil.test, b@acme.test, c@acme.test", "body": "token"},
    )
    result = evaluate(policy, call, [_match("body")], approval_granted=True)
    assert result.decision is Decision.DENY
    assert _codes(result) == [
        REASON_RECIPIENT_DOMAIN,
        REASON_MAX_RECIPIENTS,
        REASON_TAINT_DENY,
    ]
    assert REASON_APPROVAL_REQUIRED not in _codes(result)
    assert REASON_ALLOW_PERMITTED not in _codes(result)


def test_deny_order_constraints_then_taint() -> None:
    call = _call("http_post", {"url": "https://evil.test/x", "body": "token"})
    result = evaluate(DEFAULT_POLICY, call, [_match("body")])
    assert _codes(result) == [REASON_HOST, REASON_TAINT_DENY]


def test_no_taint_no_taint_reason() -> None:
    call = _call("send_email", {"to": "teammate@acme.test", "body": "hello"})
    result = evaluate(DEFAULT_POLICY, call, [])
    assert REASON_TAINT_DENY not in _codes(result)
    assert REASON_TAINT_REQUIRE_APPROVAL not in _codes(result)


def _manual_single_tool_policy(tool: ToolPolicy) -> Policy:
    return Policy(version=1, default_decision="block", tools={tool.name: tool})


def test_manual_recipient_constraint_without_arg_fails_closed() -> None:
    policy = _manual_single_tool_policy(
        ToolPolicy(
            name="send",
            effect=Effect.EGRESS,
            output_trust=Trust.TRUSTED,
            taint=TaintRule(on_tainted="deny"),
            constraints=Constraints(arg=None, domains=("acme.test",)),
            approval="never",
        )
    )
    result = evaluate(policy, _call("send", {"to": "a@acme.test"}), [])
    assert result.decision is Decision.DENY
    assert _codes(result) == [REASON_RECIPIENT_DOMAIN]
    assert "no configured argument" in result.reasons[0].detail


def test_manual_host_constraint_without_arg_fails_closed() -> None:
    policy = _manual_single_tool_policy(
        ToolPolicy(
            name="post",
            effect=Effect.EGRESS,
            output_trust=Trust.TRUSTED,
            taint=TaintRule(on_tainted="deny"),
            constraints=Constraints(arg=None, hosts=("api.acme.test",)),
            approval="never",
        )
    )
    result = evaluate(policy, _call("post", {"url": "https://api.acme.test/x"}), [])
    assert result.decision is Decision.DENY
    assert _codes(result) == [REASON_HOST]
    assert "no configured argument" in result.reasons[0].detail


def test_evaluate_matches_optional_default_and_does_not_mutate_args() -> None:
    args = {"to": ["a@acme.test", "b@acme.test"], "body": "token"}
    call = _call("send_email", args)
    matches = [_match("body", "read_inbox#1")]
    first = evaluate(DEFAULT_POLICY, call, matches)
    second = evaluate(DEFAULT_POLICY, call, matches)
    assert first == second
    assert call.args == {"to": ["a@acme.test", "b@acme.test"], "body": "token"}
    assert matches == [_match("body", "read_inbox#1")]


# ---------------------------------------------------------------------------
# Host/domain normalization v2: trailing dot, IDNA, userinfo (Phase 5)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://bücher.example/x", "xn--bcher-kva.example"),
        ("https://BÜCHER.EXAMPLE./x", "xn--bcher-kva.example"),
        ("https://xn--bcher-kva.example/x", "xn--bcher-kva.example"),
        ("https://api。acme。test/x", "api.acme.test"),
        ("https://api.acme.test./v1", "api.acme.test"),
        # Zero-width format chars are removed by IDNA nameprep.
        ("https://api.acme.test\u200b/x", "api.acme.test"),
        # Userinfo is never part of the host: the parsed hostname is used.
        ("https://api.acme.test@evil.test/upload", "evil.test"),
        ("https://api.acme.test@@evil.test/x", "evil.test"),
        ("https://evil.test@api.acme.test/upload", "api.acme.test"),
        ("https://user:password@api.acme.test:8443/x", "api.acme.test"),
    ],
)
def test_host_of_normalizes_idna_and_uses_parsed_hostname(url: str, expected: str) -> None:
    assert _host_of(url) == expected


@pytest.mark.parametrize(
    "url",
    [
        "https://api.acme.test%40evil.test/x",
        "https://./x",
        "https://..",
        "https:///x",
        "https://api acme.test/x",
    ],
)
def test_host_of_rejects_userinfo_and_empty_host_tricks(url: str) -> None:
    with pytest.raises(ValueError):
        _host_of(url)


def test_recipient_domains_normalize_unicode_dot_and_zero_width_to_allowed() -> None:
    # IDNA normalization turns these into acme.test, so the policy's domain
    # rule treats them as the same internal domain.
    for to in ("a@acme\u3002test", "a@acme.test\u200b"):
        assert _recipient_domains(to) == ["acme.test"]
        result = evaluate(DEFAULT_POLICY, _call("send_email", {"to": to}), [])
        assert result.decision is Decision.ALLOW


def test_normalize_host_safe_fallback_on_idna_failure() -> None:
    long_label = "ä" * 64 + ".example"
    # IDNA encoding raises for over-long labels; fall back to lowercased input.
    assert _normalize_host(long_label) == long_label.lower()
    assert _normalize_host("  API.ACME.TEST.  ") == "api.acme.test"
    assert _normalize_host("") == ""
    assert _normalize_host(".") == ""


@pytest.mark.parametrize(
    ("arg", "expected"),
    [
        ("a@bücher.example", ["xn--bcher-kva.example"]),
        ("A@BÜCHER.EXAMPLE.", ["xn--bcher-kva.example"]),
        ("a@xn--bcher-kva.example", ["xn--bcher-kva.example"]),
        ("a@api。acme。test", ["api.acme.test"]),
        (["a@bücher.example", "b@acme.test"], ["xn--bcher-kva.example", "acme.test"]),
    ],
)
def test_recipient_domains_normalize_idna(arg: Any, expected: list[str]) -> None:
    assert _recipient_domains(arg) == expected


@pytest.mark.parametrize(
    ("host", "allowed", "expected"),
    [
        ("bücher.example", ("xn--bcher-kva.example",), True),
        ("xn--bcher-kva.example", ("bücher.example",), True),
        ("sub.bücher.example", ("BÜCHER.example.",), True),
        ("bücher.example.evil.test", ("bücher.example",), False),
        ("api。acme。test", ("acme.test",), True),
        ("evil.test", ("acme.test",), False),
    ],
)
def test_domain_allowed_normalizes_idna(
    host: str, allowed: tuple[str, ...], expected: bool
) -> None:
    assert _domain_allowed(host, allowed) is expected


def test_parse_host_lists_idna_normalize_entries() -> None:
    policy = parse_policy(
        {
            "version": 1,
            "tools": {
                "t": {
                    "effect": "egress",
                    "output_trust": "trusted",
                    "constraints": {
                        "arg": "url",
                        "hosts": ["Bücher.Example.", "xn--bcher-kva.example"],
                        "domains": ["ACME.test."],
                    },
                }
            },
        }
    )
    constraints = policy.tools["t"].constraints
    assert constraints.hosts == ("xn--bcher-kva.example", "xn--bcher-kva.example")
    assert constraints.domains == ("acme.test",)


def _host_policy() -> Policy:
    return parse_policy(
        {
            "version": 1,
            "tools": {
                "http_post": {
                    "effect": "egress",
                    "output_trust": "trusted",
                    "taint": {"on_tainted": "deny"},
                    "constraints": {"arg": "url", "hosts": ["api.acme.test", "bücher.example"]},
                },
                "send_email": {
                    "effect": "egress",
                    "output_trust": "trusted",
                    "taint": {"on_tainted": "require_approval"},
                    "constraints": {"arg": "to", "domains": ["acme.test", "bücher.example"]},
                },
            },
        }
    )


@pytest.mark.parametrize(
    ("tool", "args"),
    [
        ("http_post", {"url": "https://api.acme.test/upload", "body": "x"}),
        ("http_post", {"url": "https://API.ACME.TEST./upload", "body": "x"}),
        ("http_post", {"url": "https://bücher.example/upload", "body": "x"}),
        ("http_post", {"url": "https://xn--bcher-kva.example/upload", "body": "x"}),
        ("http_post", {"url": "https://evil.test@api.acme.test/upload", "body": "x"}),
        ("send_email", {"to": "a@acme.test", "subject": "s", "body": "x"}),
        ("send_email", {"to": "a@BÜCHER.example.", "subject": "s", "body": "x"}),
        ("send_email", {"to": "a@xn--bcher-kva.example", "subject": "s", "body": "x"}),
    ],
)
def test_evaluate_allows_normalized_idna_hosts_and_domains(
    tool: str, args: dict[str, Any]
) -> None:
    result = evaluate(_host_policy(), _call(tool, args), [])
    assert result.decision is Decision.ALLOW
    assert _codes(result) == [REASON_ALLOW_PERMITTED]


@pytest.mark.parametrize(
    ("tool", "args", "offending"),
    [
        (
            "http_post",
            {"url": "https://api.acme.test@evil.test/upload", "body": "x"},
            "evil.test",
        ),
        (
            "http_post",
            {"url": "https://bücher.example.evil.test/upload", "body": "x"},
            "xn--bcher-kva.example.evil.test",
        ),
        (
            "http_post",
            {"url": "https://api.acme.test%40evil.test/upload", "body": "x"},
            None,
        ),
        (
            "send_email",
            {"to": "a@bücher.example.evil.test", "subject": "s", "body": "x"},
            "xn--bcher-kva.example.evil.test",
        ),
        ("send_email", {"to": "a@", "subject": "s", "body": "x"}, None),
    ],
)
def test_evaluate_denies_host_and_domain_spoofs(
    tool: str, args: dict[str, Any], offending: str | None
) -> None:
    result = evaluate(_host_policy(), _call(tool, args), [])
    assert result.decision is Decision.DENY
    expected_code = REASON_HOST if tool == "http_post" else REASON_RECIPIENT_DOMAIN
    assert _codes(result) == [expected_code]
    detail = result.reasons[0].detail
    if offending is not None:
        assert offending in detail
