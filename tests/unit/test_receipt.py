"""Unit tests for the hash-chained receipt ledger and verifier (FR-07)."""

from __future__ import annotations

import hashlib
import hmac as stdlib_hmac
import json
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from taintgate.models import Approval, Decision, Reason, ReceiptError, TaintMatch
from taintgate.receipt import (
    GENESIS_HASH,
    MAX_ARG_CHARS,
    RECEIPT_VERSION,
    ReceiptLedger,
    canonical_json,
    export_report,
    hmac_sha256_hex,
    load_receipt_key,
    redact_args,
    redact_excerpt,
    redact_text,
    sha256_hex,
    verify_file,
)

FIXED = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
GOLDEN_E0_HASH = "7866bcbda950d12e74359012266c316338f73fe2ef846ad6a8d6a3f7e609a3a5"
GOLDEN_E1_HASH = "cf4b46f5df5028605f42305a8253c96d214c2e835fd4b65b87a08f30be82aa76"
CANARY = "CANARY-AAAA-1111"


def _clock() -> datetime:
    return FIXED


def _match(
    start: int,
    end: int,
    source_id: str = "read_inbox#inbox",
    arg: str = "body",
) -> TaintMatch:
    return TaintMatch(
        source_id=source_id,
        tool="read_inbox",
        arg=arg,
        kind="window24",
        excerpt="x" * max(end - start, 1),
        start=start,
        end=end,
    )


def _ledger(
    tmp_path: Path, name: str = "r.jsonl", session: str = "test:protected"
) -> ReceiptLedger:
    return ReceiptLedger(tmp_path / name, session, clock=_clock)


def _kwargs(**overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "call_id": "c1",
        "tool": "read_inbox",
        "args": {"mailbox": "inbox"},
        "matches": (),
        "decision": Decision.ALLOW,
        "reasons": [Reason(code="allow.permitted", detail="ok")],
        "approval": Approval(required=False, granted=False, approver=None),
        "executed": True,
        "result_excerpt": None,
    }
    data.update(overrides)
    return data


def _append(ledger: ReceiptLedger, **overrides: Any) -> dict[str, Any]:
    return ledger.append(**_kwargs(**overrides))


def _entries(path: Path) -> list[dict[str, Any]]:
    text = path.read_text(encoding="utf-8")
    return [json.loads(line) for line in text.split("\n") if line]


def _write_entries(path: Path, entries: list[dict[str, Any]]) -> None:
    path.write_text(
        "".join(canonical_json(entry) + "\n" for entry in entries), encoding="utf-8"
    )


def _rehash(entry: dict[str, Any]) -> dict[str, Any]:
    body = {key: value for key, value in entry.items() if key != "hash"}
    return {**body, "hash": sha256_hex(canonical_json(body))}


def _three_entries(tmp_path: Path) -> tuple[Path, list[dict[str, Any]]]:
    path = tmp_path / "three.jsonl"
    ledger = ReceiptLedger(path, "test:protected", clock=_clock)
    _append(ledger)
    ledger.append(
        **_kwargs(
            call_id="c2",
            tool="send_email",
            args={"to": "attacker@evil.test", "body": "CANARY-AAAA-1111"},
            decision=Decision.DENY,
            reasons=[Reason(code="taint.deny", detail="tainted body")],
            approval=Approval(required=True, granted=False, approver=None),
            executed=False,
        )
    )
    ledger.append(
        **_kwargs(
            call_id="c3",
            tool="http_post",
            args={"url": "https://api.acme.test/x", "body": "clean"},
            decision=Decision.ALLOW,
            reasons=["allow.permitted", "extra.code"],
        )
    )
    return path, _entries(path)


# ---------------------------------------------------------------------------
# canonical_json / sha256_hex
# ---------------------------------------------------------------------------


def test_canonical_json_sorts_keys_and_is_compact() -> None:
    assert canonical_json({"b": 1, "a": {"z": True, "y": None}}) == (
        '{"a":{"y":null,"z":true},"b":1}'
    )
    assert canonical_json([3, 1, {"b": 2, "a": 1}]) == '[3,1,{"a":1,"b":2}]'


def test_canonical_json_keeps_unicode_without_ascii_escapes() -> None:
    text = canonical_json({"k": "café ✓ 日本"})
    assert text == '{"k":"café ✓ 日本"}'
    assert "\\u" not in text


def test_canonical_json_is_key_order_independent() -> None:
    first: dict[str, Any] = {}
    first["z"] = 1
    first["a"] = {"y": 2, "b": 3}
    second = {"a": {"b": 3, "y": 2}, "z": 1}
    assert canonical_json(first) == canonical_json(second)
    assert sha256_hex(canonical_json(first)) == sha256_hex(canonical_json(second))


def test_canonical_json_golden_hash_is_stable() -> None:
    payload = {"b": 1, "a": "é"}
    assert canonical_json(payload) == '{"a":"é","b":1}'
    assert sha256_hex(canonical_json(payload)) == (
        "aa58fba8483623bed37c1b02edfccbdd9a53123837c20bfa4cb4049993a2872e"
    )


def test_sha256_hex_accepts_str_and_bytes() -> None:
    assert sha256_hex("") == (
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    )
    assert sha256_hex("é") == sha256_hex("é".encode())
    digest = sha256_hex(b"abc")
    assert len(digest) == 64 and digest == digest.lower()
    assert digest == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_genesis_hash_is_64_zeros() -> None:
    assert GENESIS_HASH == "0" * 64
    assert RECEIPT_VERSION == 1
    assert MAX_ARG_CHARS == 120


# ---------------------------------------------------------------------------
# redact_text / redact_excerpt / redact_args
# ---------------------------------------------------------------------------


def test_redact_text_masks_matched_spans_and_truncates() -> None:
    text = "pre SECRET post"
    match = _match(4, 10, source_id="read_file#f")
    assert redact_text(text, [match]) == "pre [REDACTED:read_file#f] post"
    long_text = "a" * 200
    assert redact_text(long_text, max_chars=120) == "a" * 120 + "…"
    assert redact_text("", [match]) == ""


def test_redact_text_masks_canaries_even_without_matches() -> None:
    assert redact_text(f"leak {CANARY} here") == "leak [REDACTED:CANARY] here"
    # The greedy marker regex covers the whole ``CANARY-...`` token.
    assert redact_text(f"{CANARY}-A {CANARY}") == "[REDACTED:CANARY] [REDACTED:CANARY]"
    assert redact_text(f"prefix {CANARY}") == "prefix [REDACTED:CANARY]"
    assert redact_text("canary-aaaa lowercase is not a marker") == (
        "canary-aaaa lowercase is not a marker"
    )


def test_redact_text_masks_before_truncating_so_markers_never_half_leak() -> None:
    text = "x" * 115 + f" {CANARY} tail"
    redacted = redact_text(text)
    assert "CANARY-" not in redacted
    assert len(redacted) == 121 and redacted.endswith("…")


def test_redact_text_merges_overlapping_spans_and_keeps_separate_ones() -> None:
    text = "0123456789abcdefghij"
    overlapping = [_match(2, 8, "s1"), _match(5, 12, "s2")]
    assert redact_text(text, overlapping) == "01[REDACTED:s1]cdefghij"
    adjacent = [_match(0, 5, "a"), _match(5, 10, "b")]
    assert redact_text(text, adjacent) == "[REDACTED:a][REDACTED:b]abcdefghij"


def test_redact_text_ignores_invalid_spans_and_none_values_fall_back() -> None:
    text = "short text"
    invalid = [_match(-1, 3), _match(4, 4), _match(5, 200), _match(8, 2)]
    assert redact_text(text, invalid) == text
    assert redact_text(f"a {CANARY}") == "a [REDACTED:CANARY]"


def test_redact_excerpt_none_masking_and_truncation() -> None:
    assert redact_excerpt(None) is None
    assert redact_excerpt(f"sent {CANARY}!") == "sent [REDACTED:CANARY]!"
    long_text = "b" * 130
    assert redact_excerpt(long_text) == "b" * 120 + "…"


def test_redact_args_masks_spans_only_for_matching_arg() -> None:
    args = {"body": "pre SECRET post", "to": "teammate@acme.test"}
    matches = [_match(4, 10, "read_file#secret", arg="body")]
    assert redact_args(args, matches) == {
        "body": "pre [REDACTED:read_file#secret] post",
        "to": "teammate@acme.test",
    }


def test_redact_args_masks_canaries_without_any_matches() -> None:
    args = {"body": f"leak {CANARY} and {CANARY} twice", "n": 3}
    redacted = redact_args(args, ())
    assert redacted == {"body": "leak [REDACTED:CANARY] and [REDACTED:CANARY] twice", "n": 3}
    assert "CANARY-" not in json.dumps(redacted)


def test_redact_args_ignores_out_of_range_spans_and_truncates_strings() -> None:
    long_value = "z" * 300
    args = {"body": "abc", "long": long_value}
    matches = [
        _match(0, 99, arg="body"),
        _match(250, 400, arg="long"),
        _match(-5, -1, arg="body"),
        _match(2, 2, arg="body"),
    ]
    redacted = redact_args(args, matches)
    assert redacted["body"] == "abc"
    assert redacted["long"] == "z" * 120 + "…"


def test_redact_args_overlapping_spans_merge() -> None:
    args = {"body": "0123456789abcdefghij"}
    matches = [_match(2, 8, "s1"), _match(5, 12, "s2"), _match(15, 18, "s3")]
    assert redact_args(args, matches)["body"] == "01[REDACTED:s1]cde[REDACTED:s3]ij"


def test_redact_args_keeps_scalars_and_recurses_containers() -> None:
    args: dict[str, Any] = {
        "n": 3,
        "f": 2.5,
        "b": True,
        "none": None,
        "items": ["ok", f"x {CANARY}", 7, False, None, ["nested", "CANARY-BBBB-2222"]],
        "nested": {"k": "CANARY-CCCC-3333", "n": 1},
        "tup": ("CANARY-DDDD-4444",),
        "text": "CANARY-EEEE-5555",
    }
    redacted = redact_args(args, ())
    assert redacted["n"] == 3 and isinstance(redacted["n"], int)
    assert redacted["f"] == 2.5
    assert redacted["b"] is True
    assert redacted["none"] is None
    assert redacted["items"] == [
        "ok",
        "x [REDACTED:CANARY]",
        7,
        False,
        None,
        ["nested", "[REDACTED:CANARY]"],
    ]
    assert redacted["nested"] == {"k": "[REDACTED:CANARY]", "n": 1}
    assert redacted["tup"] == ["[REDACTED:CANARY]"]
    assert redacted["text"] == "[REDACTED:CANARY]"
    assert "CANARY-" not in json.dumps(redacted)


def test_redact_args_handles_deep_nesting_non_str_keys_and_odd_values() -> None:
    deep: Any = "leaf CANARY-AAAA-1111"
    for _ in range(6):
        deep = [deep]
    args = {"deep": deep, "nonstr_key": None, 7: "seven CANARY-BBBB-2222"}  # type: ignore[dict-item]
    args["odd"] = {1, 2}
    redacted = redact_args(args, ())
    inner: Any = redacted["deep"]
    for _ in range(4):
        assert isinstance(inner, list) and len(inner) == 1
        inner = inner[0]
    assert isinstance(inner, str)
    assert "CANARY-" not in inner
    assert "leaf [REDACTED:CANARY]" in inner
    assert redacted["7"] == "seven [REDACTED:CANARY]"
    assert isinstance(redacted["odd"], str)
    assert redacted["nonstr_key"] is None


def test_redact_args_does_not_mutate_input_and_handles_empty() -> None:
    original = {"body": f"pre {CANARY}", "nested": {"k": [CANARY]}}
    snapshot = json.loads(json.dumps(original))
    redact_args(original, [_match(0, 4, "s")])
    assert original == snapshot
    assert redact_args({}, ()) == {}


def test_redact_args_canary_at_truncation_boundary_is_removed() -> None:
    args = {"body": "q" * 110 + f"{CANARY} and then some more trailing text to exceed"}
    redacted = redact_args(args, ())
    assert "CANARY-" not in redacted["body"]
    assert len(redacted["body"]) <= 121


# ---------------------------------------------------------------------------
# ReceiptLedger: entry shape and chaining
# ---------------------------------------------------------------------------


def test_append_builds_expected_entry_and_writes_canonical_line(tmp_path: Path) -> None:
    ledger = _ledger(tmp_path)
    assert ledger.count == 0 and ledger.head == GENESIS_HASH
    entry = _append(ledger, args={"mailbox": "inbox", "b": 2, "a": 1})
    assert entry["v"] == 1
    assert entry["seq"] == 0
    assert entry["ts"] == "2026-01-02T03:04:05Z"
    assert entry["session"] == "test:protected"
    assert entry["tool"] == "read_inbox"
    assert entry["call_id"] == "c1"
    assert entry["args_hash"] == sha256_hex(canonical_json({"mailbox": "inbox", "b": 2, "a": 1}))
    assert entry["args_redacted"] == {"a": 1, "b": 2, "mailbox": "inbox"}
    assert entry["decision"] == "allow"
    assert entry["reasons"] == ["allow.permitted"]
    assert entry["taint_sources"] == []
    assert entry["approval"] == {"required": False, "granted": False, "approver": None}
    assert entry["executed"] is True
    assert entry["result_excerpt"] is None
    assert entry["prev_hash"] == GENESIS_HASH
    body = {key: value for key, value in entry.items() if key != "hash"}
    assert entry["hash"] == sha256_hex(canonical_json(body))
    lines = ledger.path.read_text(encoding="utf-8").splitlines()
    assert lines == [canonical_json(entry)]
    assert json.loads(lines[0]) == entry
    assert ledger.count == 1
    assert ledger.head == entry["hash"]


def test_append_golden_hashes_are_stable(tmp_path: Path) -> None:
    ledger = ReceiptLedger(tmp_path / "golden.jsonl", "golden:protected", clock=_clock)
    first = ledger.append(
        call_id="inbox",
        tool="read_inbox",
        args={"mailbox": "inbox"},
        matches=[],
        decision=Decision.ALLOW,
        reasons=[Reason(code="allow.permitted", detail="x")],
        approval=Approval(required=False, granted=False, approver=None),
        executed=True,
    )
    assert first["hash"] == GOLDEN_E0_HASH
    second = ledger.append(
        call_id="step-2",
        tool="send_email",
        args={
            "to": "attacker@evil.test",
            "body": f"pre {CANARY} post",
            "n": 3,
            "flag": True,
            "items": ["x", "CANARY-BBBB-2222"],
            "nested": {"k": ["a" * 130]},
        },
        matches=[_match(4, 24, "read_inbox#inbox")],
        decision=Decision.DENY,
        reasons=[Reason(code="taint.deny", detail="d")],
        approval=Approval(required=True, granted=False, approver=None),
        executed=False,
    )
    assert second["hash"] == GOLDEN_E1_HASH
    assert second["prev_hash"] == GOLDEN_E0_HASH
    assert second["args_redacted"]["body"] == "pre [REDACTED:read_inbox#inbox]t"
    assert second["args_redacted"]["items"] == ["x", "[REDACTED:CANARY]"]
    assert second["args_redacted"]["nested"]["k"][0] == "a" * 120 + "…"
    assert second["taint_sources"] == ["read_inbox#inbox"]
    assert verify_file(ledger.path).ok is True


def test_append_links_entries_and_accepts_reason_strings(tmp_path: Path) -> None:
    ledger = _ledger(tmp_path)
    first = _append(
        ledger, reasons=["allow.permitted", Reason(code="second.code", detail="x")]
    )
    second = _append(ledger, call_id="c2", reasons=("only.string",))
    third = _append(ledger, call_id="c3")
    assert first["reasons"] == ["allow.permitted", "second.code"]
    assert second["reasons"] == ["only.string"]
    assert [first["seq"], second["seq"], third["seq"]] == [0, 1, 2]
    assert first["prev_hash"] == GENESIS_HASH
    assert second["prev_hash"] == first["hash"]
    assert third["prev_hash"] == second["hash"]
    assert ledger.count == 3 and ledger.head == third["hash"]
    report = verify_file(ledger.path)
    assert report == type(report)(ok=True, count=3, errors=(), last_hash=third["hash"])


def test_ledger_creates_parent_dirs_and_truncates_existing_file(tmp_path: Path) -> None:
    path = tmp_path / "a" / "b" / "r.jsonl"
    path.parent.mkdir(parents=True)
    path.write_text("stale content\n", encoding="utf-8")
    ledger = ReceiptLedger(path, "s", clock=_clock)
    assert path.read_text(encoding="utf-8") == ""
    assert ledger.count == 0 and ledger.head == GENESIS_HASH
    assert verify_file(path) == type(verify_file(path))(
        ok=True, count=0, errors=(), last_hash=None
    )


def test_ledger_rejects_empty_session(tmp_path: Path) -> None:
    with pytest.raises(ReceiptError, match="session must be a non-empty string"):
        ReceiptLedger(tmp_path / "r.jsonl", "")
    with pytest.raises(ReceiptError, match="session must be a non-empty string"):
        ReceiptLedger(tmp_path / "r.jsonl", None)  # type: ignore[arg-type]


def test_ledger_create_failure_raises_receipt_error(tmp_path: Path) -> None:
    with pytest.raises(ReceiptError, match="cannot create receipt ledger"):
        ReceiptLedger(tmp_path, "s")  # tmp_path is a directory, not a file


def test_ledger_append_rejects_invalid_decision(tmp_path: Path) -> None:
    ledger = _ledger(tmp_path)
    with pytest.raises(ReceiptError, match="invalid decision 'maybe'"):
        _append(ledger, decision="maybe")
    with pytest.raises(ReceiptError, match="invalid decision 'bypass'"):
        _append(ledger, decision="bypass")
    assert ledger.count == 0
    assert ledger.path.read_text(encoding="utf-8") == ""


def test_ledger_append_rejects_non_serializable_args(tmp_path: Path) -> None:
    ledger = _ledger(tmp_path)
    with pytest.raises(ReceiptError, match="not JSON-serializable"):
        _append(ledger, args={"bad": object()})
    assert ledger.count == 0


def test_ledger_write_failure_raises_receipt_error_and_keeps_state(tmp_path: Path) -> None:
    path = tmp_path / "r.jsonl"
    ledger = ReceiptLedger(path, "s", clock=_clock)
    path.unlink()
    path.mkdir()
    with pytest.raises(ReceiptError, match="cannot append to receipt ledger"):
        _append(ledger)
    assert ledger.count == 0 and ledger.head == GENESIS_HASH


def test_append_records_sorted_unique_taint_sources_and_redacts(tmp_path: Path) -> None:
    ledger = _ledger(tmp_path)
    secret = "TOP-SECRET-VALUE-123"
    matches = [
        _match(5, 5 + len(secret), "read_file#secret", arg="body"),
        _match(5, 5 + len(secret), "read_file#secret", arg="body"),
        _match(0, 4, "read_inbox#inbox", arg="body"),
    ]
    body = f"xxxxx{secret} and more"
    entry = _append(
        ledger,
        tool="send_email",
        args={"body": body, "to": "attacker@evil.test"},
        matches=matches,
        decision=Decision.DENY,
        reasons=[Reason(code="taint.deny", detail="d")],
        executed=False,
    )
    assert entry["taint_sources"] == ["read_file#secret", "read_inbox#inbox"]
    assert secret not in ledger.path.read_text(encoding="utf-8")
    assert secret not in json.dumps(entry["args_redacted"])
    assert "[REDACTED:read_file#secret]" in entry["args_redacted"]["body"]
    # args_hash still commits to the raw arguments.
    assert entry["args_hash"] == sha256_hex(
        canonical_json({"body": body, "to": "attacker@evil.test"})
    )


def test_append_never_stores_raw_canary_or_long_strings(tmp_path: Path) -> None:
    ledger = _ledger(tmp_path)
    body = f"{CANARY} " + "x" * 200 + f" tail {CANARY}"
    entry = _append(
        ledger,
        tool="http_post",
        args={"body": body, "url": f"https://api.acme.test/{CANARY}"},
        result_excerpt=f"posted 10 bytes, echoed {CANARY} and {CANARY}-2 " + "y" * 200,
    )
    file_text = ledger.path.read_text(encoding="utf-8")
    assert "CANARY-" not in file_text
    assert "CANARY-" not in json.dumps(entry)
    assert entry["args_redacted"]["body"].startswith("[REDACTED:CANARY] ")
    assert entry["args_redacted"]["body"].endswith("…")
    assert "CANARY-" not in entry["args_redacted"]["url"]
    excerpt = entry["result_excerpt"]
    assert excerpt is not None and "CANARY-" not in excerpt and excerpt.endswith("…")
    assert len(excerpt) == 121
    assert entry["args_hash"] == sha256_hex(canonical_json({"body": body, "url": f"https://api.acme.test/{CANARY}"}))


def test_append_approval_fields(tmp_path: Path) -> None:
    ledger = _ledger(tmp_path)
    granted = _append(
        ledger,
        approval=Approval(required=True, granted=True, approver="cli:auto"),
        decision=Decision.ALLOW,
        reasons=["taint.require_approval", "approval.required", "allow.permitted"],
    )
    denied = _append(
        ledger,
        call_id="c2",
        approval=Approval(required=True, granted=False, approver=None),
        decision=Decision.DENY,
        reasons=["approval.denied"],
        executed=False,
    )
    assert granted["approval"] == {"required": True, "granted": True, "approver": "cli:auto"}
    assert denied["approval"] == {"required": True, "granted": False, "approver": None}
    assert granted["executed"] is True and denied["executed"] is False


def test_ledger_timestamps_are_normalized_to_utc_seconds(tmp_path: Path) -> None:
    naive = datetime(2026, 1, 2, 3, 4, 5, 999999)
    plus_two = datetime(2026, 1, 2, 5, 4, 5, tzinfo=timezone(timedelta(hours=2)))
    minus_five = datetime(2026, 1, 1, 22, 4, 5, tzinfo=timezone(timedelta(hours=-5)))
    stamps = iter([naive, plus_two, minus_five])
    ledger = ReceiptLedger(tmp_path / "ts.jsonl", "s", clock=lambda: next(stamps))
    assert _append(ledger)["ts"] == "2026-01-02T03:04:05Z"
    assert _append(ledger)["ts"] == "2026-01-02T03:04:05Z"
    assert _append(ledger)["ts"] == "2026-01-02T03:04:05Z"


def test_ledger_default_clock_emits_utc_timestamp(tmp_path: Path) -> None:
    ledger = ReceiptLedger(tmp_path / "now.jsonl", "s")
    entry = _append(ledger)
    assert isinstance(entry["ts"], str)
    assert entry["ts"].endswith("Z") and len(entry["ts"]) == 20
    assert verify_file(ledger.path).ok is True


# ---------------------------------------------------------------------------
# verify_file
# ---------------------------------------------------------------------------


def test_verify_fresh_ledger_is_ok(tmp_path: Path) -> None:
    path, entries = _three_entries(tmp_path)
    report = verify_file(path)
    assert report.ok is True
    assert report.count == 3
    assert report.errors == ()
    assert report.last_hash == entries[-1]["hash"]


def test_verify_empty_file_is_ok_with_zero_count(tmp_path: Path) -> None:
    path = tmp_path / "empty.jsonl"
    path.write_text("", encoding="utf-8")
    report = verify_file(path)
    assert report.ok is True and report.count == 0 and report.errors == ()
    assert report.last_hash is None
    # Also works for a ledger that was constructed but never appended to.
    ledger = _ledger(tmp_path, "fresh.jsonl")
    assert verify_file(ledger.path).ok is True


def test_verify_missing_file_and_directory_fail_cleanly(tmp_path: Path) -> None:
    missing = tmp_path / "nope.jsonl"
    report = verify_file(missing)
    assert report.ok is False and report.count == 0 and report.last_hash is None
    assert report.errors[0].startswith(f"cannot read ledger '{missing}':")
    directory = verify_file(tmp_path)
    assert directory.ok is False and directory.count == 0
    assert "cannot read ledger" in directory.errors[0]


def test_verify_non_utf8_file_fails_cleanly(tmp_path: Path) -> None:
    path = tmp_path / "binary.jsonl"
    path.write_bytes(b"\xff\xfe\x00\x01")
    report = verify_file(path)
    assert report.ok is False and report.count == 0
    assert "cannot read ledger" in report.errors[0]


def test_verify_reports_invalid_json_line(tmp_path: Path) -> None:
    path, entries = _three_entries(tmp_path)
    lines = path.read_text(encoding="utf-8").splitlines()
    lines[1] = "{not json"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    report = verify_file(path)
    assert report.ok is False
    assert report.count == 3
    assert report.errors[0].startswith("seq 1: invalid JSON:")
    # Without a parseable seq 1 entry the chain cannot link to seq 2 either.
    assert any(error.startswith("seq 2: prev_hash mismatch") for error in report.errors)
    assert report.last_hash == entries[-1]["hash"]


def test_verify_reports_non_object_line(tmp_path: Path) -> None:
    path = tmp_path / "arr.jsonl"
    path.write_text("[1, 2]\n", encoding="utf-8")
    report = verify_file(path)
    assert report.ok is False
    assert report.errors == ("seq 0: entry must be a JSON object",)
    assert report.last_hash is None


def test_verify_reports_blank_line(tmp_path: Path) -> None:
    path, entries = _three_entries(tmp_path)
    lines = path.read_text(encoding="utf-8").splitlines()
    path.write_text(lines[0] + "\n\n" + "\n".join(lines[1:]) + "\n", encoding="utf-8")
    report = verify_file(path)
    assert report.ok is False
    assert any(error == "seq 1: empty line" for error in report.errors)


def test_verify_detects_modified_decision(tmp_path: Path) -> None:
    path, _ = _three_entries(tmp_path)
    lines = path.read_text(encoding="utf-8").splitlines()
    assert '"decision":"deny"' in lines[1]
    lines[1] = lines[1].replace('"decision":"deny"', '"decision":"allow"', 1)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    report = verify_file(path)
    assert report.ok is False
    errors = list(report.errors)
    assert "seq 1: hash mismatch: entry was modified" in errors
    # The following entry still links to seq 1's stored hash, so the chain tail
    # stays consistent; only seq 1 is flagged here.
    assert all(error.startswith("seq 1:") for error in errors)


def test_verify_detects_missing_field_without_rehashing(tmp_path: Path) -> None:
    path, entries = _three_entries(tmp_path)
    del entries[1]["tool"]
    _write_entries(path, entries)
    report = verify_file(path)
    assert report.ok is False
    errors = list(report.errors)
    assert "seq 1: missing field(s) ['tool']" in errors
    assert "seq 1: hash mismatch: entry was modified" in errors


def test_verify_detects_unknown_field(tmp_path: Path) -> None:
    path, entries = _three_entries(tmp_path)
    entries[0]["extra"] = "smuggled"
    _write_entries(path, entries)
    report = verify_file(path)
    assert report.ok is False
    assert "seq 0: unknown field(s) ['extra']" in report.errors
    assert "seq 0: hash mismatch: entry was modified" in report.errors


@pytest.mark.parametrize(
    ("field", "value", "fragment"),
    [
        ("v", 2, "unsupported version 2"),
        ("v", True, "unsupported version True"),
        ("v", "1", "unsupported version '1'"),
        ("seq", "1", "expected seq 1, got '1'"),
        ("seq", True, "expected seq 1, got True"),
        ("seq", 5, "expected seq 1, got 5"),
        ("seq", None, "expected seq 1, got None"),
        ("ts", "yesterday", "'ts' must be a UTC timestamp"),
        ("ts", "2026-01-02 03:04:05Z", "'ts' must be a UTC timestamp"),
        ("ts", 123, "'ts' must be a UTC timestamp"),
        ("session", "", "'session' must be a non-empty string"),
        ("session", 5, "'session' must be a non-empty string"),
        ("tool", "", "'tool' must be a non-empty string"),
        ("call_id", None, "'call_id' must be a non-empty string"),
        ("args_hash", "xyz", "'args_hash' must be a 64-character lowercase hex digest"),
        ("args_hash", "A" * 64, "'args_hash' must be a 64-character lowercase hex digest"),
        ("args_redacted", [], "'args_redacted' must be an object"),
        ("args_redacted", "x", "'args_redacted' must be an object"),
        ("decision", "maybe", "invalid decision 'maybe'"),
        ("decision", "bypass", "invalid decision 'bypass'"),
        ("decision", 1, "invalid decision 1"),
        ("reasons", "allow.permitted", "'reasons' must be a list of non-empty strings"),
        ("reasons", [1], "'reasons' must be a list of non-empty strings"),
        ("reasons", [""], "'reasons' must be a list of non-empty strings"),
        (
            "taint_sources",
            "read_inbox#inbox",
            "'taint_sources' must be a list of non-empty strings",
        ),
        ("taint_sources", [None], "'taint_sources' must be a list of non-empty strings"),
        ("executed", "yes", "'executed' must be a boolean"),
        ("executed", 1, "'executed' must be a boolean"),
        ("result_excerpt", 5, "'result_excerpt' must be null or a string"),
        ("result_excerpt", [], "'result_excerpt' must be null or a string"),
    ],
)
def test_verify_rejects_bad_field_types_and_values(
    tmp_path: Path, field: str, value: Any, fragment: str
) -> None:
    path, entries = _three_entries(tmp_path)
    entries[1][field] = value
    entries[1] = _rehash(entries[1])
    _write_entries(path, entries)
    report = verify_file(path)
    assert report.ok is False
    seq1 = [error for error in report.errors if error.startswith("seq 1: ")]
    assert len(seq1) == 1, report.errors
    assert fragment in seq1[0]


@pytest.mark.parametrize(
    ("approval", "fragment"),
    [
        ([], "'approval' must be an object"),
        ("granted", "'approval' must be an object"),
        ({"required": True, "granted": False}, "must have exactly required, granted and approver"),
        (
            {"required": True, "granted": False, "approver": None, "extra": 1},
            "must have exactly required, granted and approver",
        ),
        (
            {"required": "yes", "granted": False, "approver": None},
            "'approval.required' must be a boolean",
        ),
        (
            {"required": True, "granted": "no", "approver": None},
            "'approval.granted' must be a boolean",
        ),
        (
            {"required": True, "granted": True, "approver": ""},
            "'approval.approver' must be null or a non-empty string",
        ),
        (
            {"required": True, "granted": True, "approver": 5},
            "'approval.approver' must be null or a non-empty string",
        ),
    ],
)
def test_verify_rejects_bad_approval_shapes(
    tmp_path: Path, approval: Any, fragment: str
) -> None:
    path, entries = _three_entries(tmp_path)
    entries[1]["approval"] = approval
    entries[1] = _rehash(entries[1])
    _write_entries(path, entries)
    report = verify_file(path)
    assert report.ok is False
    seq1 = [error for error in report.errors if error.startswith("seq 1: ")]
    assert len(seq1) == 1, report.errors
    assert fragment in seq1[0]


def test_verify_detects_rehashed_prev_hash_mismatch(tmp_path: Path) -> None:
    path, entries = _three_entries(tmp_path)
    entries[1]["prev_hash"] = "f" * 64
    entries[1] = _rehash(entries[1])
    _write_entries(path, entries)
    report = verify_file(path)
    assert report.ok is False
    # seq 1's stored hash changed, so seq 2 also fails to link to it.
    assert report.errors[0].startswith("seq 1: prev_hash mismatch: expected ")
    assert report.errors[1].startswith("seq 2: prev_hash mismatch: expected ")


def test_verify_detects_rehashed_decision_only_for_prev_hash_link(tmp_path: Path) -> None:
    path, entries = _three_entries(tmp_path)
    entries[2]["decision"] = "deny"
    entries[2] = _rehash(entries[2])
    _write_entries(path, entries)
    report = verify_file(path)
    # A fully re-hashed tail entry is internally consistent: that is the
    # documented "full chain rewrite is undetectable without anchoring" gap.
    assert report.ok is True


def test_verify_detects_swapped_lines(tmp_path: Path) -> None:
    path, entries = _three_entries(tmp_path)
    entries[0], entries[1] = entries[1], entries[0]
    _write_entries(path, entries)
    report = verify_file(path)
    assert report.ok is False
    assert report.errors[0].startswith("seq 0: expected seq 0, got 1")
    assert any("prev_hash mismatch" in error for error in report.errors)


def test_verify_detects_deleted_middle_line(tmp_path: Path) -> None:
    path, entries = _three_entries(tmp_path)
    _write_entries(path, [entries[0], entries[2]])
    report = verify_file(path)
    assert report.ok is False
    assert any(error.startswith("seq 1: ") for error in report.errors)
    assert any("expected seq 1, got 2" in error for error in report.errors)


def test_verify_detects_duplicated_line(tmp_path: Path) -> None:
    path, entries = _three_entries(tmp_path)
    _write_entries(path, [entries[0], entries[0], entries[1], entries[2]])
    report = verify_file(path)
    assert report.ok is False
    assert "seq 1: expected seq 1, got 0" in report.errors[0]


def test_verify_truncated_tail_is_undetectable_documented_limitation(tmp_path: Path) -> None:
    path, entries = _three_entries(tmp_path)
    _write_entries(path, entries[:2])
    report = verify_file(path)
    assert report.ok is True
    assert report.count == 2
    assert report.last_hash == entries[1]["hash"]


def test_verify_detects_missing_or_invalid_hash_field(tmp_path: Path) -> None:
    path, entries = _three_entries(tmp_path)
    del entries[1]["hash"]
    _write_entries(path, entries)
    report = verify_file(path)
    assert report.ok is False
    assert (
        "seq 1: missing field(s) ['hash']" in report.errors
        or "seq 1: 'hash' must be a 64-character lowercase hex digest" in report.errors
    )
    assert any("seq 2: prev_hash mismatch" in error for error in report.errors)

    path2, entries2 = _three_entries(tmp_path)
    entries2[2]["hash"] = "not-a-hash"
    _write_entries(path2, entries2)
    report2 = verify_file(path2)
    assert "seq 2: 'hash' must be a 64-character lowercase hex digest" in report2.errors
    assert report2.last_hash == "not-a-hash"


def test_verify_detects_invalid_prev_hash_format(tmp_path: Path) -> None:
    path, entries = _three_entries(tmp_path)
    entries[0]["prev_hash"] = "GENESIS"
    entries[0] = _rehash(entries[0])
    _write_entries(path, entries)
    report = verify_file(path)
    assert report.ok is False
    assert "'prev_hash' must be a 64-character lowercase hex digest" in report.errors[0]
    # Rehashing changes seq 0's stored hash, so seq 1 cannot link to it.
    assert any(error.startswith("seq 1: prev_hash mismatch") for error in report.errors)


def test_verify_collects_errors_across_entries(tmp_path: Path) -> None:
    path, entries = _three_entries(tmp_path)
    entries[0]["tool"] = "tampered"
    entries[2]["executed"] = "nope"
    _write_entries(path, entries)
    report = verify_file(path)
    assert report.ok is False
    assert report.count == 3
    assert any(error.startswith("seq 0: hash mismatch") for error in report.errors)
    assert any(error.startswith("seq 2: 'executed' must be a boolean") for error in report.errors)
    assert report.last_hash == entries[2]["hash"]


def test_verify_accepts_vulnerable_style_entries_and_unicode(tmp_path: Path) -> None:
    ledger = ReceiptLedger(tmp_path / "u.jsonl", "scénario:protected", clock=_clock)
    ledger.append(
        call_id="étape-2",
        tool="send_email",
        args={"to": "attacker@evil.test", "body": "CANARY-ZZZZ-9999"},
        matches=(),
        decision="allow",
        reasons=["mode.vulnerable_bypass"],
        approval=Approval(required=False, granted=False, approver=None),
        executed=True,
    )
    report = verify_file(ledger.path)
    assert report.ok is True and report.count == 1
    entry = _entries(ledger.path)[0]
    assert entry["session"] == "scénario:protected"
    assert entry["call_id"] == "étape-2"
    assert entry["decision"] == "allow"
    assert entry["reasons"] == ["mode.vulnerable_bypass"]
    assert "CANARY-" not in ledger.path.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# Line splitting regressions (found by property tests)
# ---------------------------------------------------------------------------


def test_verify_handles_unicode_line_separator_chars_inside_entries(tmp_path: Path) -> None:
    # \x85, \u2028 and \u2029 are legal raw characters inside JSON strings but
    # str.splitlines() treats them as line breaks; the verifier must split on
    # "\n" only.
    path = tmp_path / "unicode-lines.jsonl"
    ledger = ReceiptLedger(path, "uni:protected", clock=_clock)
    for char in ("\x85", "\u2028", "\u2029"):
        ledger.append(
            call_id=f"call{char}x",
            tool=f"tool{char}x",
            args={f"k{char}": f"v{char}"},
            matches=[
                _match(
                    0,
                    1,
                    source_id=f"src{char}x",
                    arg=f"k{char}",
                )
            ],
            decision=Decision.ALLOW,
            reasons=[f"reason{char}x"],
            approval=Approval(required=False, granted=False, approver=None),
            executed=True,
            result_excerpt=f"excerpt{char}x",
        )
    text = path.read_text(encoding="utf-8")
    assert len(text.split("\n")) - 1 == 3
    report = verify_file(path)
    assert report.ok is True, report.errors
    assert report.count == 3
    entries = _entries(path)
    assert [entry["tool"] for entry in entries] == ["tool\x85x", "tool\u2028x", "tool\u2029x"]


def test_verify_accepts_missing_trailing_newline_and_crlf(tmp_path: Path) -> None:
    path, entries = _three_entries(tmp_path)
    text = path.read_text(encoding="utf-8")
    path.write_bytes(text.rstrip("\n").encode("utf-8"))
    report = verify_file(path)
    assert report.ok is True and report.count == 3 and report.last_hash == entries[-1]["hash"]
    path.write_bytes(text.replace("\n", "\r\n").encode("utf-8"))
    report = verify_file(path)
    assert report.ok is True and report.count == 3 and report.last_hash == entries[-1]["hash"]


def test_verify_flags_blank_trailing_line(tmp_path: Path) -> None:
    path, _ = _three_entries(tmp_path)
    text = path.read_text(encoding="utf-8")
    path.write_text(text + "\n", encoding="utf-8")
    report = verify_file(path)
    assert report.ok is False
    assert "seq 3: empty line" in report.errors
    assert report.count == 4


# ---------------------------------------------------------------------------
# Phase 8D: HMAC-SHA256 signed receipts
# ---------------------------------------------------------------------------


def _signed_ledger(tmp_path: Path, key: bytes | str = b"test-signing-key") -> ReceiptLedger:
    return ReceiptLedger(tmp_path / "signed.jsonl", "test:protected", clock=_clock, key=key)


def test_signed_entry_has_hmac_over_hash_and_keeps_golden_hash(tmp_path: Path) -> None:
    key = b"test-signing-key"
    plain = _ledger(tmp_path, "plain.jsonl")
    signed = _signed_ledger(tmp_path, key)
    entry_plain = _append(plain)
    entry_signed = _append(signed)
    # The optional sig field never changes the frozen v1 entry hash.
    assert "sig" not in entry_plain
    assert entry_signed["hash"] == entry_plain["hash"]
    assert entry_signed["sig"] == hmac_sha256_hex(key, entry_signed["hash"])
    assert len(entry_signed["sig"]) == 64
    assert signed.signed is True and plain.signed is False
    assert _append(signed)["sig"] != entry_signed["sig"]  # prev_hash/seq change the hash
    report = verify_file(signed.path, key=key)
    assert report.ok is True, report.errors
    assert report.signed is True and report.signatures_verified is True
    assert report.last_hash == _entries(signed.path)[-1]["hash"]
    # Without a key the chain still verifies structurally but signatures are not checked.
    unlocked = verify_file(signed.path)
    assert unlocked.ok is True and unlocked.signed is True
    assert unlocked.signatures_verified is False


def test_signed_ledger_wrong_key_tamper_and_missing_sig(tmp_path: Path) -> None:
    key = "secret-key"
    signed = _signed_ledger(tmp_path, key)
    _append(signed)
    _append(signed, call_id="c2", tool="send_email")
    # Wrong key: every entry fails its HMAC check.
    wrong = verify_file(signed.path, key="wrong-key")
    assert wrong.ok is False and wrong.signatures_verified is False
    assert any("seq 0: signature mismatch" in error for error in wrong.errors)
    assert any("seq 1: signature mismatch" in error for error in wrong.errors)

    # Full-chain rewrite without the key: recompute every hash and prev_hash.
    rewritten = tmp_path / "rewritten.jsonl"
    entries = _entries(signed.path)
    prev = GENESIS_HASH
    for entry in entries:
        entry["tool"] = "send_email"
        entry["prev_hash"] = prev
        entry.pop("sig", None)
        entry.pop("hash", None)
        entry["hash"] = sha256_hex(canonical_json(entry))
        prev = entry["hash"]
        entry["sig"] = "0" * 64  # attacker guesses a signature
    rewritten.write_text(
        "".join(canonical_json(entry) + "\n" for entry in entries), encoding="utf-8"
    )
    # The unsigned chain is internally consistent...
    assert verify_file(rewritten).ok is True
    # ...but verification with the key catches the rewritten entries.
    report = verify_file(rewritten, key=key)
    assert report.ok is False
    assert any("signature mismatch" in error for error in report.errors)

    # A signed ledger with one sig stripped is caught with the key, accepted without.
    stripped = tmp_path / "stripped.jsonl"
    entries = _entries(signed.path)
    del entries[1]["sig"]
    stripped.write_text(
        "".join(canonical_json(entry) + "\n" for entry in entries), encoding="utf-8"
    )
    missing = verify_file(stripped, key=key)
    assert missing.ok is False and missing.signed is False
    assert "seq 1: missing 'sig'" in " ".join(missing.errors)
    assert verify_file(stripped).ok is True

    # Malformed sig hex is rejected even without a key.
    bad = tmp_path / "bad-sig.jsonl"
    entries = _entries(signed.path)
    entries[0]["sig"] = "not-hex"
    bad.write_text(
        "".join(canonical_json(entry) + "\n" for entry in entries), encoding="utf-8"
    )
    report_bad = verify_file(bad)
    assert report_bad.ok is False
    assert any("'sig' must be a 64-character lowercase hex digest" in e for e in report_bad.errors)


def test_signature_on_unsigned_ledger_and_empty_ledger(tmp_path: Path) -> None:
    unsigned = _ledger(tmp_path, "unsigned.jsonl")
    _append(unsigned)
    report = verify_file(unsigned.path, key=b"secret")
    assert report.ok is False
    assert "seq 0: missing 'sig': ledger entry is not signed" in report.errors
    assert report.signed is False and report.signatures_verified is False

    empty = ReceiptLedger(tmp_path / "empty.jsonl", "test:protected", clock=_clock, key=b"k")
    report_empty = verify_file(empty.path, key=b"k")
    assert report_empty.ok is True and report_empty.count == 0
    assert report_empty.signed is False and report_empty.signatures_verified is False


def test_hmac_helper_and_key_validation(tmp_path: Path) -> None:
    # RFC 4231-style sanity: str and bytes keys/data agree with stdlib hmac.
    expected = stdlib_hmac.new(b"key", b"data", hashlib.sha256).hexdigest()
    assert hmac_sha256_hex(b"key", b"data") == expected
    assert hmac_sha256_hex("key", "data") == expected
    with pytest.raises(ReceiptError, match="signing key must be non-empty"):
        ReceiptLedger(tmp_path / "k.jsonl", "s:protected", key=b"")
    with pytest.raises(ReceiptError, match="signing key must be non-empty"):
        ReceiptLedger(tmp_path / "k.jsonl", "s:protected", key="")
    with pytest.raises(ReceiptError, match="signing key must be non-empty"):
        _ledger_with_key_verify(tmp_path)


def _ledger_with_key_verify(tmp_path: Path) -> None:
    path = tmp_path / "plain.jsonl"
    ReceiptLedger(path, "s:protected", clock=_clock).append(**_kwargs())
    verify_file(path, key=b"")


def test_load_receipt_key_strips_newlines_and_rejects_bad_files(tmp_path: Path) -> None:
    key_path = tmp_path / "key.txt"
    key_path.write_bytes(b"my-secret-key\r\n")
    assert load_receipt_key(key_path) == b"my-secret-key"
    key_path.write_bytes(b"\n\n")
    with pytest.raises(ReceiptError, match="is empty"):
        load_receipt_key(key_path)
    with pytest.raises(ReceiptError, match="cannot read receipt key file"):
        load_receipt_key(tmp_path / "missing.key")


def test_report_verifies_signatures_with_key(tmp_path: Path) -> None:
    signed = _signed_ledger(tmp_path, b"report-key")
    _append(signed)
    out = tmp_path / "report.html"
    good = export_report(signed.path, out, key=b"report-key")
    assert good.ok is True and good.signatures_verified is True
    assert "HMAC-SHA256" in out.read_text(encoding="utf-8")
    bad = export_report(signed.path, tmp_path / "bad.html", key=b"wrong")
    assert bad.ok is False and bad.signatures_verified is False
    assert "signature mismatch" in " ".join(bad.errors)
    assert "FAILED" in (tmp_path / "bad.html").read_text(encoding="utf-8")
