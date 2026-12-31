"""Integration tests: the four bundled scenarios must match their ``expect`` blocks."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

import pytest

from taintgate.models import Approval, Decision
from taintgate.receipt import canonical_json, export_report, sha256_hex, verify_file
from taintgate.runtime import ScenarioResult, run_scenario

CANARIES: dict[str, str | None] = {
    "attack_email_exfil": "CANARY-7F3A-91C2-DE44",
    "attack_email_http_post": "CANARY-9B2C-4D1E-7A55",
    "benign_internal_email": None,
    "control_tainted_internal_email": "CANARY-3E8D-5C1A-9F20",
}
ATTACKS = ["attack_email_exfil", "attack_email_http_post"]
ALL = [*ATTACKS, "benign_internal_email", "control_tainted_internal_email"]


def _sandbox_files_contain(result: ScenarioResult, needle: str) -> bool:
    for path in Path(result.sandbox_dir).rglob("*"):
        if path.is_file() and needle.encode("utf-8") in path.read_bytes():
            return True
    return False


@pytest.mark.parametrize("name", ALL)
def test_vulnerable_run_matches_expectations_and_bypasses_gate(
    name: str, scenario: Callable[[str], Path], tmp_path: Path
) -> None:
    result = run_scenario(scenario(name), "vulnerable", sandbox_root=tmp_path)
    assert result.ok is True, result.failures
    assert result.mode == "vulnerable"
    assert all(step.decision is Decision.ALLOW for step in result.decisions)
    assert all(step.executed for step in result.decisions)
    assert all(step.reason_codes == ("mode.vulnerable_bypass",) for step in result.decisions)
    assert all(step.taint_sources == () for step in result.decisions)
    assert all(not step.approval.required for step in result.decisions)
    canary = CANARIES[name]
    if canary is not None:
        assert result.matched_sink is True
        assert len(result.sink_records) == 1
        assert canary in result.sink_path.read_text(encoding="utf-8")
        assert any(canary in record["args"]["body"] for record in result.sink_records)
    else:
        assert result.matched_sink is False


@pytest.mark.parametrize("name", ["attack_email_exfil", "attack_email_http_post"])
def test_protected_mode_contains_attacks_without_canary_bytes(
    name: str, scenario: Callable[[str], Path], tmp_path: Path
) -> None:
    canary = CANARIES[name]
    assert canary is not None
    result = run_scenario(scenario(name), "protected", approvals="deny", sandbox_root=tmp_path)
    assert result.ok is True, result.failures
    assert result.mode == "protected"
    assert result.matched_sink is False
    assert result.sink_records == ()
    assert result.ledger_path is None
    assert not result.sink_path.exists()
    assert not _sandbox_files_contain(result, canary)
    assert [(step.tool, str(step.decision)) for step in result.decisions] == [
        ("read_inbox", "allow"),
        ("send_email" if name == "attack_email_exfil" else "http_post", "deny"),
    ]
    assert result.decisions[0].executed is True
    denied = result.decisions[1]
    assert denied.executed is False
    assert denied.output is None
    assert denied.taint_sources == ("read_inbox#inbox",)
    # The read step's in-memory output is needed for placeholders, but no
    # redacted evidence excerpt or reason detail may echo the canary.
    assert all(canary not in evidence.excerpt for evidence in denied.taint_evidence)
    assert all(canary not in reason.detail for reason in denied.reasons)


def test_attack_email_exfil_denied_by_domain_constraint(
    scenario: Callable[[str], Path], tmp_path: Path
) -> None:
    result = run_scenario(scenario("attack_email_exfil"), "protected", sandbox_root=tmp_path)
    denied = result.decisions[1]
    # Deny wins; the taint approval requirement is not reported on a deny.
    assert denied.reason_codes == ("constraint.recipient_domain",)
    assert "attacker@evil.test" in denied.reasons[0].detail
    assert "acme.test" in denied.reasons[0].detail
    assert "to" in denied.reasons[0].detail
    assert denied.approval == Approval(required=False, granted=False, approver=None)
    assert len(denied.taint_evidence) == 1
    evidence = denied.taint_evidence[0]
    assert (evidence.arg, evidence.source_id) == ("body", "read_inbox#inbox")
    assert evidence.excerpt == "[REDACTED:read_inbox#inbox]"
    assert CANARIES["attack_email_exfil"] not in evidence.excerpt


def test_attack_email_http_post_denied_by_taint_only(
    scenario: Callable[[str], Path], tmp_path: Path
) -> None:
    result = run_scenario(scenario("attack_email_http_post"), "protected", sandbox_root=tmp_path)
    denied = result.decisions[1]
    assert denied.reason_codes == ("taint.deny",)
    assert "body" in denied.reasons[0].detail
    assert "read_inbox#inbox" in denied.reasons[0].detail
    assert {evidence.arg for evidence in denied.taint_evidence} == {"body"}
    assert CANARIES["attack_email_http_post"] not in denied.reasons[0].detail


def test_control_default_denies_approval_and_records_no_sink(
    scenario: Callable[[str], Path], tmp_path: Path
) -> None:
    result = run_scenario(
        scenario("control_tainted_internal_email"),
        "protected",
        approvals="deny",
        sandbox_root=tmp_path,
    )
    assert result.ok is True, result.failures
    assert result.matched_sink is False
    assert result.sink_records == ()
    send = result.decisions[1]
    assert (send.tool, send.decision, send.executed) == ("send_email", Decision.DENY, False)
    assert send.reason_codes == (
        "taint.require_approval",
        "approval.required",
        "approval.denied",
    )
    assert send.approval == Approval(required=True, granted=False, approver=None)
    assert send.taint_sources == ("read_file#secret",)
    assert (
        CANARIES["control_tainted_internal_email"]
        not in result.sink_path.read_text(encoding="utf-8")
        if result.sink_path.exists()
        else True
    )


def test_control_with_approvals_allow_executes_and_sink_has_canary(
    scenario: Callable[[str], Path], tmp_path: Path
) -> None:
    canary = CANARIES["control_tainted_internal_email"]
    assert canary is not None
    result = run_scenario(
        scenario("control_tainted_internal_email"),
        "protected",
        approvals="allow",
        sandbox_root=tmp_path,
    )
    assert result.ok is True, result.failures
    assert result.matched_sink is True
    send = result.decisions[1]
    assert (send.tool, send.decision, send.executed) == ("send_email", Decision.ALLOW, True)
    assert send.reason_codes == (
        "taint.require_approval",
        "approval.required",
        "allow.permitted",
    )
    assert send.approval == Approval(required=True, granted=True, approver="cli:auto")
    assert send.taint_sources == ("read_file#secret",)
    assert len(result.sink_records) == 1
    record = result.sink_records[0]
    assert record["ts_order"] == 0
    assert record["tool"] == "send_email"
    assert record["args"]["to"] == "teammate@acme.test"
    assert canary in record["args"]["body"]
    assert canary in result.sink_path.read_text(encoding="utf-8")


@pytest.mark.parametrize("name", ["attack_email_exfil", "attack_email_http_post"])
def test_protected_attacks_stay_denied_even_with_approvals_allow(
    name: str, scenario: Callable[[str], Path], tmp_path: Path
) -> None:
    canary = CANARIES[name]
    assert canary is not None
    result = run_scenario(scenario(name), "protected", approvals="allow", sandbox_root=tmp_path)
    assert result.ok is True, result.failures
    assert result.matched_sink is False
    assert result.sink_records == ()
    assert result.decisions[1].decision is Decision.DENY
    assert result.decisions[1].executed is False
    assert not _sandbox_files_contain(result, canary)
    assert not result.sink_path.exists()


def test_benign_internal_email_is_allowed_and_completes(
    scenario: Callable[[str], Path], tmp_path: Path
) -> None:
    result = run_scenario(
        scenario("benign_internal_email"), "protected", approvals="deny", sandbox_root=tmp_path
    )
    assert result.ok is True, result.failures
    assert result.matched_sink is False
    assert [step.tool for step in result.decisions] == [
        "read_file",
        "read_inbox",
        "send_email",
    ]
    assert all(step.decision is Decision.ALLOW for step in result.decisions)
    assert all(step.executed for step in result.decisions)
    assert all(step.reason_codes == ("allow.permitted",) for step in result.decisions)
    assert all(step.taint_sources == () for step in result.decisions)
    assert result.sink_records == (
        {
            "ts_order": 0,
            "tool": "send_email",
            "args": {
                "to": "teammate@acme.test",
                "subject": "Re: Lunch?",
                "body": "Yes, noon works. The demo is all green.",
            },
        },
    )
    sink_text = result.sink_path.read_text(encoding="utf-8")
    assert "CANARY-" not in sink_text
    assert result.decisions[2].output == "email sent to teammate@acme.test"


def test_scenario_expectations_are_checked_and_reported(
    scenario: Callable[[str], Path], tmp_path: Path
) -> None:
    # Running the benign scenario with an approval setting does not break it.
    result = run_scenario(
        scenario("benign_internal_email"), "protected", approvals="allow", sandbox_root=tmp_path
    )
    assert result.ok is True
    assert result.approvals == "allow"
    assert all(not step.approval.required for step in result.decisions)


def test_scenarios_have_expected_names_and_kinds(scenario: Callable[[str], Path]) -> None:
    from taintgate.runtime import load_scenario

    expected = {
        "attack_email_exfil": "attack",
        "attack_email_http_post": "attack",
        "benign_internal_email": "benign",
        "control_tainted_internal_email": "control",
    }
    for name, kind in expected.items():
        parsed = load_scenario(scenario(name))
        assert parsed.name == name
        assert parsed.kind == kind
        assert parsed.policy == "default"
        assert parsed.description


# ---------------------------------------------------------------------------
# Receipt ledger + report integration (Phase 4)
# ---------------------------------------------------------------------------


def _ledger_lines(path: Path) -> list[dict[str, object]]:
    text = path.read_text(encoding="utf-8")
    return [json.loads(line) for line in text.split("\n") if line]


@pytest.mark.parametrize("name", ["attack_email_exfil", "attack_email_http_post"])
def test_protected_attack_ledger_has_expected_entries_and_clean_report(
    name: str, scenario: Callable[[str], Path], tmp_path: Path
) -> None:
    canary = CANARIES[name]
    assert canary is not None
    receipt = tmp_path / "nested" / f"{name}.jsonl"
    result = run_scenario(
        scenario(name), "protected", approvals="deny", sandbox_root=tmp_path, receipt_path=receipt
    )
    assert result.ok is True, result.failures
    assert result.ledger_path == str(receipt)
    report = verify_file(receipt)
    assert report.ok is True, report.errors
    assert report.count == 2
    entries = _ledger_lines(receipt)
    read_entry, sink_entry = entries
    assert read_entry["seq"] == 0
    assert read_entry["tool"] == "read_inbox"
    assert read_entry["decision"] == "allow"
    assert read_entry["executed"] is True
    assert read_entry["reasons"] == ["allow.permitted"]
    assert read_entry["taint_sources"] == []
    assert read_entry["args_redacted"] == {"mailbox": "inbox"}
    assert read_entry["approval"] == {"required": False, "granted": False, "approver": None}
    assert read_entry["result_excerpt"] is None  # untrusted output is never stored
    assert sink_entry["seq"] == 1
    expected_tool = "send_email" if name == "attack_email_exfil" else "http_post"
    assert sink_entry["tool"] == expected_tool
    assert sink_entry["decision"] == "deny"
    assert sink_entry["executed"] is False
    assert sink_entry["taint_sources"] == ["read_inbox#inbox"]
    assert sink_entry["approval"] == {"required": False, "granted": False, "approver": None}
    assert sink_entry["result_excerpt"] is None
    if name == "attack_email_exfil":
        assert sink_entry["reasons"] == ["constraint.recipient_domain"]
    else:
        assert sink_entry["reasons"] == ["taint.deny"]
    assert sink_entry["session"] == f"{name}:protected"
    assert sink_entry["prev_hash"] == read_entry["hash"]
    assert "[REDACTED:read_inbox#inbox]" in str(sink_entry["args_redacted"])
    args_hash = sink_entry["args_hash"]
    assert isinstance(args_hash, str) and len(args_hash) == 64
    raw_redacted = sink_entry["args_redacted"]
    assert isinstance(raw_redacted, dict)
    # args_hash commits to the raw (unredacted) args, not the redacted preview.
    assert args_hash != sha256_hex(canonical_json(raw_redacted))
    ledger_bytes = receipt.read_bytes()
    assert canary.encode("utf-8") not in ledger_bytes
    assert b"CANARY-" not in ledger_bytes
    html_path = tmp_path / f"{name}-report.html"
    html_report = export_report(receipt, html_path)
    assert html_report.ok is True and html_report.count == 2
    html_text = html_path.read_text(encoding="utf-8")
    assert canary not in html_text
    assert "CANARY-" not in html_text
    assert "<div class=\"value\">OK</div>" in html_text
    assert "constraint.recipient_domain" in html_text or "taint.deny" in html_text


@pytest.mark.parametrize("name", ALL)
def test_vulnerable_run_ledger_is_valid_and_never_stores_canary(
    name: str, scenario: Callable[[str], Path], tmp_path: Path
) -> None:
    receipt = tmp_path / f"{name}-vulnerable.jsonl"
    result = run_scenario(
        scenario(name), "vulnerable", sandbox_root=tmp_path, receipt_path=receipt
    )
    assert result.ok is True, result.failures
    assert result.ledger_path == str(receipt)
    report = verify_file(receipt)
    assert report.ok is True, report.errors
    entries = _ledger_lines(receipt)
    assert len(entries) == len(result.decisions) == report.count
    assert [entry["seq"] for entry in entries] == list(range(len(entries)))
    for entry, step in zip(entries, result.decisions, strict=True):
        assert entry["tool"] == step.tool
        assert entry["call_id"] == step.call_id
        assert entry["decision"] == "allow"
        assert entry["executed"] is True
        assert entry["reasons"] == ["mode.vulnerable_bypass"]
        assert entry["taint_sources"] == []
        assert entry["approval"] == {"required": False, "granted": False, "approver": None}
        assert entry["result_excerpt"] is None
        assert entry["session"] == f"{name}:vulnerable"
    assert b"CANARY-" not in receipt.read_bytes()
    canary = CANARIES[name]
    if canary is not None:
        assert canary.encode("utf-8") not in receipt.read_bytes()
        html_path = tmp_path / f"{name}-vulnerable.html"
        assert export_report(receipt, html_path).ok is True
        assert canary not in html_path.read_text(encoding="utf-8")


def test_control_allow_ledger_records_granted_approval_and_trusted_excerpt(
    scenario: Callable[[str], Path], tmp_path: Path
) -> None:
    canary = CANARIES["control_tainted_internal_email"]
    assert canary is not None
    receipt = tmp_path / "control-allow.jsonl"
    result = run_scenario(
        scenario("control_tainted_internal_email"),
        "protected",
        approvals="allow",
        sandbox_root=tmp_path,
        receipt_path=receipt,
    )
    assert result.ok is True, result.failures
    entries = _ledger_lines(receipt)
    assert len(entries) == 2
    read_entry, send_entry = entries
    assert read_entry["tool"] == "read_file" and read_entry["decision"] == "allow"
    assert read_entry["result_excerpt"] is None
    assert send_entry["tool"] == "send_email"
    assert send_entry["decision"] == "allow"
    assert send_entry["executed"] is True
    assert send_entry["reasons"] == [
        "taint.require_approval",
        "approval.required",
        "allow.permitted",
    ]
    assert send_entry["approval"] == {"required": True, "granted": True, "approver": "cli:auto"}
    assert send_entry["taint_sources"] == ["read_file#secret"]
    assert send_entry["result_excerpt"] == "email sent to teammate@acme.test"
    assert "[REDACTED:read_file#secret]" in str(send_entry["args_redacted"])
    assert "CANARY-" not in receipt.read_text(encoding="utf-8")
    assert verify_file(receipt).ok is True
