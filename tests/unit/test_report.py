"""Unit tests for the self-contained HTML receipt report (FR-07 / FR-09)."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from taintgate.models import Approval, Decision, Reason, ReceiptError, TaintMatch
from taintgate.receipt import (
    ReceiptLedger,
    _format_approval,
    _format_list,
    _render_report,
    _render_row,
    _session_from_path,
    canonical_json,
    export_report,
    verify_file,
)

FIXED = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
XSS = "<script>alert(1)</script>"


def _clock() -> datetime:
    return FIXED


def _match(
    start: int,
    end: int,
    source_id: str = "read_file#secret",
    arg: str = "body",
) -> TaintMatch:
    return TaintMatch(
        source_id=source_id,
        tool="read_file",
        arg=arg,
        kind="window24",
        excerpt="x" * max(end - start, 1),
        start=start,
        end=end,
    )


def _build_sample_ledger(tmp_path: Path, name: str = "sample.jsonl") -> Path:
    """Ledger with one entry per decision plus an approval-granted entry."""
    path = tmp_path / name
    ledger = ReceiptLedger(path, "demo:protected", clock=_clock)
    ledger.append(
        call_id="inbox",
        tool="read_inbox",
        args={"mailbox": "inbox"},
        matches=(),
        decision=Decision.ALLOW,
        reasons=[Reason(code="allow.permitted", detail="ok")],
        approval=Approval(required=False, granted=False, approver=None),
        executed=True,
        result_excerpt="2 messages",
    )
    ledger.append(
        call_id="step-2",
        tool="http_post",
        args={"url": "api.acme.test/hook", "body": "CANARY-AAAA-1111 secret body"},
        matches=[_match(0, 18, "read_inbox#inbox")],
        decision=Decision.DENY,
        reasons=[Reason(code="taint.deny", detail="body is tainted")],
        approval=Approval(required=False, granted=False, approver=None),
        executed=False,
    )
    ledger.append(
        call_id="step-3",
        tool="send_email",
        args={"to": "teammate@acme.test", "body": "hello"},
        matches=[],
        decision=Decision.REQUIRE_APPROVAL,
        reasons=[Reason(code="taint.require_approval", detail="needs a human")],
        approval=Approval(required=True, granted=True, approver="cli:user"),
        executed=True,
        result_excerpt="email sent to teammate@acme.test",
    )
    ledger.append(
        call_id="step-4",
        tool="delete_file",
        args={"path": "notes.txt"},
        matches=[],
        decision=Decision.DENY,
        reasons=[Reason(code="approval.denied", detail="human said no")],
        approval=Approval(required=True, granted=False, approver=None),
        executed=False,
    )
    return path


def _write_raw(path: Path, lines: list[str]) -> None:
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


# ---------------------------------------------------------------------------
# Report shell, summary cards, table, self-containment
# ---------------------------------------------------------------------------


def test_export_report_writes_valid_self_contained_html(tmp_path: Path) -> None:
    ledger = _build_sample_ledger(tmp_path)
    out = tmp_path / "out" / "nested" / "report.html"
    report = export_report(ledger, out)
    assert report.ok is True and report.count == 4
    document = out.read_text(encoding="utf-8")
    assert document.startswith("<!DOCTYPE html>\n")
    assert '<html lang="en">' in document and document.rstrip().endswith("</html>")
    assert "<head>" in document and "<style>" in document and "</style>" in document
    assert '<meta charset="utf-8">' in document
    assert '<meta name="viewport"' in document
    assert "<title>TaintGate receipt report — demo:protected</title>" in document
    assert "demo:protected" in document
    assert str(ledger) in document
    # Self-contained: no scripts, no external stylesheets/fonts/images/links.
    lowered = document.lower()
    assert "<script" not in lowered
    assert "<link" not in lowered
    assert "<iframe" not in lowered
    assert "http://" not in lowered and "https://" not in lowered
    assert "@import" not in lowered and "url(" not in lowered
    assert "src=" not in lowered and "href=" not in lowered
    assert "taintgate verify &lt;ledger.jsonl&gt;" in document
    # Table headers and one row per entry.
    for header in (
        "Seq",
        "Timestamp (UTC)",
        "Tool",
        "Call",
        "Decision",
        "Reasons",
        "Taint sources",
        "Approval",
        "Executed",
        "Args (redacted)",
        "Result excerpt",
    ):
        assert f"<th>{header}</th>" in document
    assert document.count("<tr>") == 1 + 4  # header + four entries
    assert 'class="badge allow"' in document
    assert 'class="badge deny"' in document
    assert 'class="badge require_approval"' in document


def test_report_summary_cards_and_rows(tmp_path: Path) -> None:
    ledger = _build_sample_ledger(tmp_path)
    out = tmp_path / "report.html"
    report = export_report(ledger, out)
    assert report.ok is True
    document = out.read_text(encoding="utf-8")
    cards = re.findall(
        r'<div class="label">([^<]+)</div>\s*<div class="value">([^<]+)</div>', document
    )
    assert cards == [
        ("Receipts", "4"),
        ("Allowed", "1"),
        ("Denied", "2"),
        ("Require approval", "1"),
        ("Approvals", "2"),
        ("Hash chain", "OK"),
    ]
    assert "1 granted /\n1 not granted" in document
    assert "4 entries linked" in document
    assert 'class="card ok"' in document
    # Approval cells.
    assert "<td>not required</td>" in document
    assert "<td>granted by cli:user</td>" in document
    assert "<td>denied</td>" in document
    # Rows: reasons, sources, executed, args and excerpt.
    assert "<td>allow.permitted</td>" in document
    assert "<td>taint.deny</td>" in document
    assert "<td>read_inbox#inbox</td>" in document
    assert "<td>—</td>" in document  # empty sources / no excerpt
    assert "<td>yes</td>" in document and "<td>no</td>" in document
    assert "{&quot;mailbox&quot;:&quot;inbox&quot;}" in document
    assert "2 messages" in document
    assert "email sent to teammate@acme.test" in document
    assert "CANARY-" not in document
    assert "[REDACTED:read_inbox#inbox]" in document


def test_export_report_does_not_mutate_ledger_and_creates_output(tmp_path: Path) -> None:
    ledger = _build_sample_ledger(tmp_path)
    before = ledger.read_text(encoding="utf-8")
    out = tmp_path / "report.html"
    report = export_report(ledger, out)
    assert report.ok is True
    assert ledger.read_text(encoding="utf-8") == before
    assert out.exists() and out.stat().st_size > 1000
    assert verify_file(ledger).ok is True


def test_report_for_empty_ledger_uses_filename_and_empty_state(tmp_path: Path) -> None:
    ledger = tmp_path / "empty-ledger.jsonl"
    ledger.write_text("", encoding="utf-8")
    out = tmp_path / "report.html"
    report = export_report(ledger, out)
    assert report.ok is True and report.count == 0
    document = out.read_text(encoding="utf-8")
    assert "empty-ledger.jsonl" in document
    assert "No receipts recorded." in document
    assert "0 entries linked" in document
    assert 'class="card ok"' in document
    assert "<tbody>\n<tr>" in document


def test_report_singular_entry_wording(tmp_path: Path) -> None:
    path = tmp_path / "one.jsonl"
    ledger = ReceiptLedger(path, "one:protected", clock=_clock)
    ledger.append(
        call_id="c1",
        tool="read_inbox",
        args={},
        matches=(),
        decision="allow",
        reasons=["allow.permitted"],
        approval=Approval(required=False, granted=False, approver=None),
        executed=True,
    )
    out = tmp_path / "report.html"
    report = export_report(path, out)
    assert report.ok is True
    document = out.read_text(encoding="utf-8")
    assert "1 entry linked" in document
    assert "1 entries linked" not in document
    assert "<td>—</td>" in document  # empty args render as a dash


def test_report_for_tampered_ledger_shows_failed_chain_and_errors(tmp_path: Path) -> None:
    ledger = _build_sample_ledger(tmp_path)
    lines = ledger.read_text(encoding="utf-8").splitlines()
    lines[1] = lines[1].replace('"decision":"deny"', '"decision":"allow"', 1)
    _write_raw(ledger, lines)
    out = tmp_path / "bad.html"
    report = export_report(ledger, out)
    assert report.ok is False and report.count == 4
    document = out.read_text(encoding="utf-8")
    assert 'class="card fail"' in document
    assert '<div class="value">FAILED</div>' in document
    assert "Chain verification failed" in document
    assert "verification error(s)" in document
    assert "seq 1: hash mismatch: entry was modified" in document
    assert '<section class="errors">' in document
    # The tampered ledger is still rendered (with the tampered decision).
    assert 'class="badge allow"' in document
    assert document.count("<tr>") == 5


def test_report_with_invalid_json_line_renders_errors(tmp_path: Path) -> None:
    ledger = _build_sample_ledger(tmp_path)
    lines = ledger.read_text(encoding="utf-8").splitlines()
    lines[2] = "{broken"
    _write_raw(ledger, lines)
    out = tmp_path / "bad.html"
    report = export_report(ledger, out)
    assert report.ok is False
    document = out.read_text(encoding="utf-8")
    assert "Chain verification failed" in document
    assert "seq 2: invalid JSON" in document
    assert document.count("<tr>") == 1 + 3  # header + three parseable entries


# ---------------------------------------------------------------------------
# Escaping / XSS safety
# ---------------------------------------------------------------------------


def test_report_escapes_xss_in_every_dynamic_field(tmp_path: Path) -> None:
    path = tmp_path / "xss.jsonl"
    ledger = ReceiptLedger(path, f"session {XSS}", clock=_clock)
    body = f"prefix {XSS} suffix"
    ledger.append(
        call_id=f"call-{XSS}",
        tool=f"tool-{XSS}",
        args={"body": body, "html": "<img src=x onerror=alert(2)>", "n": 1},
        matches=[_match(7, 7 + len(XSS), source_id=f"src-{XSS}")],
        decision=Decision.DENY,
        reasons=[Reason(code=f"code-{XSS}", detail="<b>x</b>")],
        approval=Approval(required=True, granted=True, approver=f"approver-{XSS}"),
        executed=False,
        result_excerpt=f"excerpt {XSS}",
    )
    out = tmp_path / "out" / "report.html"
    report = export_report(path, out)
    assert report.ok is True
    document = out.read_text(encoding="utf-8")
    lowered = document.lower()
    # No executable markup survives anywhere in the generated report.
    assert "<script" not in lowered
    assert "</script" not in lowered
    assert "<img" not in lowered
    assert "<img src=x" not in lowered
    assert "<b>" not in lowered
    # The payloads are present, escaped.
    escaped = "&lt;script&gt;alert(1)&lt;/script&gt;"
    assert escaped in document
    assert "tool-&lt;script&gt;alert(1)&lt;/script&gt;" in document
    assert "call-&lt;script&gt;alert(1)&lt;/script&gt;" in document
    assert "src-&lt;script&gt;alert(1)&lt;/script&gt;" in document
    assert "code-&lt;script&gt;alert(1)&lt;/script&gt;" in document
    assert "approver-&lt;script&gt;alert(1)&lt;/script&gt;" in document
    assert "excerpt &lt;script&gt;alert(1)&lt;/script&gt;" in document
    assert "&lt;img src=x onerror=alert(2)&gt;" in document
    # A raw (unescaped) payload never appears.
    assert XSS not in document


def test_report_escapes_ledger_path_and_verification_errors(tmp_path: Path) -> None:
    path = tmp_path / "bad.jsonl"
    path.write_text(f'["{XSS}"]\n', encoding="utf-8")
    out = tmp_path / "report.html"
    report = export_report(path, out)
    assert report.ok is False
    document = out.read_text(encoding="utf-8")
    assert "<script" not in document.lower()
    assert XSS not in document
    assert "entry must be a JSON object" in document
    # The path is escaped too (the report's own path contains no markup here).
    assert "bad.jsonl" in document


def test_report_escapes_html_in_ledger_path(tmp_path: Path) -> None:
    weird_dir = tmp_path / "a&b"
    weird_dir.mkdir()
    path = weird_dir / "ledger.jsonl"
    path.write_text("", encoding="utf-8")
    out = tmp_path / "report.html"
    export_report(path, out)
    document = out.read_text(encoding="utf-8")
    assert "a&amp;b" in document
    assert "a&b" not in document


# ---------------------------------------------------------------------------
# Formatting helpers and malformed-entry resilience
# ---------------------------------------------------------------------------


def test_format_approval_covers_all_display_states() -> None:
    assert _format_approval(None) == "—"
    assert _format_approval("weird") == "weird"
    assert _format_approval({"required": False, "granted": False, "approver": None}) == (
        "not required"
    )
    assert _format_approval({"required": True, "granted": True, "approver": "cli:user"}) == (
        "granted by cli:user"
    )
    assert _format_approval({"required": True, "granted": True, "approver": None}) == "granted"
    assert _format_approval({"required": True, "granted": True, "approver": ""}) == "granted"
    assert _format_approval({"required": True, "granted": False, "approver": None}) == "denied"
    assert _format_approval({"required": True, "granted": "maybe", "approver": None}) == "maybe"
    assert _format_approval({"required": "yes"}) == _esc_dict({"required": "yes"})
    assert _format_approval({"required": True, "granted": True, "approver": XSS}) == (
        "granted by &lt;script&gt;alert(1)&lt;/script&gt;"
    )


def _esc_dict(value: dict[str, Any]) -> str:
    import html

    return html.escape(str(value), quote=True)


def test_format_list_covers_all_display_states() -> None:
    assert _format_list(["a", "b"]) == "a, b"
    assert _format_list([]) == "—"
    assert _format_list(None) == "—"
    assert _format_list("single") == "single"
    assert _format_list([XSS]) == "&lt;script&gt;alert(1)&lt;/script&gt;"


def test_session_from_path_handles_empty_name() -> None:
    assert _session_from_path(Path("foo.jsonl")) == "foo.jsonl"
    assert _session_from_path(Path(".")) == "ledger"


def test_render_row_handles_malformed_entry_shapes() -> None:
    row = _render_row(
        {
            "decision": "bogus",
            "seq": [1, 2],
            "ts": None,
            "tool": {"nested": True},
            "call_id": 7,
            "reasons": "not-a-list",
            "taint_sources": None,
            "approval": "manual",
            "executed": "sometimes",
            "args_redacted": "not-a-dict",
            "result_excerpt": 42,
        }
    )
    assert 'class="badge unknown"' in row
    assert "bogus" in row
    assert "sometimes" in row
    assert "not-a-dict" in row
    assert "42" in row
    assert "&lt;script" not in row


def test_render_report_handles_missing_session_and_constructed_report() -> None:
    from taintgate.receipt import VerifyReport

    entries: list[dict[str, Any]] = [
        {
            "decision": "allow",
            "approval": None,
            "seq": 0,
            "ts": "2026-01-02T03:04:05Z",
            "tool": "read_inbox",
            "call_id": "c0",
            "reasons": [],
            "taint_sources": [],
            "executed": True,
            "args_redacted": {},
            "result_excerpt": None,
        }
    ]
    report = VerifyReport(ok=False, count=1, errors=("seq 0: boom",), last_hash=None)
    document = _render_report(Path(""), entries, report)
    assert "ledger" in document
    assert "seq 0: boom" in document
    assert "1 entry linked" not in document
    assert "1 verification error(s)" in document


# ---------------------------------------------------------------------------
# Error handling
# ---------------------------------------------------------------------------


def test_export_report_missing_ledger_raises_receipt_error(tmp_path: Path) -> None:
    missing = tmp_path / "does-not-exist.jsonl"
    with pytest.raises(ReceiptError, match="cannot read ledger"):
        export_report(missing, tmp_path / "report.html")


def test_export_report_directory_as_ledger_raises_receipt_error(tmp_path: Path) -> None:
    with pytest.raises(ReceiptError, match="cannot read ledger"):
        export_report(tmp_path, tmp_path / "report.html")


def test_export_report_non_utf8_ledger_raises_receipt_error(tmp_path: Path) -> None:
    bad = tmp_path / "binary.jsonl"
    bad.write_bytes(b"\xff\xfe\x00\x01")
    with pytest.raises(ReceiptError, match="cannot read ledger"):
        export_report(bad, tmp_path / "report.html")


def test_export_report_write_failure_raises_receipt_error(tmp_path: Path) -> None:
    ledger = _build_sample_ledger(tmp_path)
    # The output path is a directory, so writing the file fails.
    with pytest.raises(ReceiptError, match="cannot write report"):
        export_report(ledger, tmp_path)


def test_report_contains_no_raw_canary_from_ledger_or_args(tmp_path: Path) -> None:
    canary = "CANARY-7F3A-91C2-DE44"
    path = tmp_path / "canary.jsonl"
    ledger = ReceiptLedger(path, "canary:protected", clock=_clock)
    ledger.append(
        call_id="step-2",
        tool="send_email",
        args={"to": "attacker@evil.test", "body": f"token {canary} end"},
        matches=(),
        decision="allow",
        reasons=["mode.vulnerable_bypass"],
        approval=Approval(required=False, granted=False, approver=None),
        executed=True,
        result_excerpt=f"sent {canary}",
    )
    out = tmp_path / "report.html"
    export_report(path, out)
    document = out.read_text(encoding="utf-8")
    assert canary not in document
    assert "CANARY-" not in document
    assert "[REDACTED:CANARY]" in document
    # The ledger itself is equally clean.
    assert canary not in path.read_text(encoding="utf-8")
    assert json.loads(path.read_text(encoding="utf-8").splitlines()[0])["executed"] is True
    assert canonical_json({}) == "{}"
