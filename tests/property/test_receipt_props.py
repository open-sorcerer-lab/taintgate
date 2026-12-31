"""Property-based tests for receipt ledgers, canon JSON and tamper detection (Phase 4)."""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from taintgate.models import Approval, Decision, Reason, TaintMatch
from taintgate.receipt import ReceiptLedger, canonical_json, sha256_hex, verify_file

FIXED = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
UNICODE_TEXT = st.text(
    alphabet=st.characters(blacklist_categories=("Cs",)), min_size=1, max_size=24
)
SAFE_TEXT = st.text(
    alphabet=st.characters(
        min_codepoint=0x20, blacklist_categories=("Cs",), blacklist_characters="CANARY-"
    ),
    min_size=1,
    max_size=24,
)
ARG_KEY = st.text(
    alphabet=st.characters(min_codepoint=33, blacklist_categories=("Cs",)),
    min_size=1,
    max_size=8,
)
ARG_VALUE: st.SearchStrategy[Any] = st.recursive(
    st.none()
    | st.booleans()
    | st.integers(min_value=-10_000, max_value=10_000)
    | SAFE_TEXT,
    lambda children: st.lists(children, max_size=3),
    max_leaves=5,
)
JSON_VALUE: st.SearchStrategy[Any] = st.recursive(
    st.none()
    | st.booleans()
    | st.integers(min_value=-(10**12), max_value=10**12)
    | st.floats(allow_nan=False, allow_infinity=False, width=64)
    | st.text(max_size=10),
    lambda children: st.lists(children, max_size=4)
    | st.dictionaries(st.text(max_size=5), children, max_size=4),
    max_leaves=12,
)
DECISIONS = [Decision.ALLOW, Decision.DENY, Decision.REQUIRE_APPROVAL]
MUTABLE_FIELDS = [
    "v",
    "seq",
    "ts",
    "session",
    "tool",
    "call_id",
    "args_hash",
    "args_redacted",
    "decision",
    "reasons",
    "taint_sources",
    "approval",
    "executed",
    "result_excerpt",
    "prev_hash",
    "hash",
]


@dataclass(frozen=True)
class EntrySpec:
    call_id: str
    tool: str
    args: dict[str, Any]
    matches: tuple[TaintMatch, ...]
    decision: Decision
    reason_codes: tuple[str, ...]
    approval: Approval
    executed: bool
    result_excerpt: str | None


@st.composite
def entry_specs(draw: st.DrawFn) -> list[EntrySpec]:
    count = draw(st.integers(min_value=1, max_value=6))
    specs: list[EntrySpec] = []
    for _ in range(count):
        args = draw(st.dictionaries(ARG_KEY, ARG_VALUE, max_size=3))
        arg_names = list(args) or ["body"]
        match_count = draw(st.integers(min_value=0, max_value=2))
        matches = tuple(
            TaintMatch(
                source_id=draw(UNICODE_TEXT),
                tool=draw(UNICODE_TEXT),
                arg=draw(st.sampled_from(arg_names)),
                kind="window24",
                excerpt="x",
                start=draw(st.integers(min_value=0, max_value=20)),
                end=draw(st.integers(min_value=21, max_value=40)),
            )
            for _ in range(match_count)
        )
        reason_codes = tuple(draw(st.lists(UNICODE_TEXT, min_size=1, max_size=3)))
        specs.append(
            EntrySpec(
                call_id=draw(UNICODE_TEXT),
                tool=draw(UNICODE_TEXT),
                args=args,
                matches=matches,
                decision=draw(st.sampled_from(DECISIONS)),
                reason_codes=reason_codes,
                approval=Approval(
                    required=draw(st.booleans()),
                    granted=draw(st.booleans()),
                    approver=draw(st.none() | UNICODE_TEXT),
                ),
                executed=draw(st.booleans()),
                result_excerpt=draw(st.none() | UNICODE_TEXT),
            )
        )
    return specs


@st.composite
def ledger_selection(draw: st.DrawFn) -> tuple[list[EntrySpec], int, str]:
    specs = draw(entry_specs())
    target = draw(st.integers(min_value=0, max_value=len(specs) - 1))
    field = draw(st.sampled_from(MUTABLE_FIELDS))
    return specs, target, field


def _write_ledger(
    path: Path, specs: list[EntrySpec], session: str = "prop:protected"
) -> list[dict[str, Any]]:
    ledger = ReceiptLedger(path, session, clock=lambda: FIXED)
    entries = []
    for spec in specs:
        entries.append(
            ledger.append(
                call_id=spec.call_id,
                tool=spec.tool,
                args=spec.args,
                matches=spec.matches,
                decision=spec.decision,
                reasons=[Reason(code=code, detail="prop") for code in spec.reason_codes],
                approval=spec.approval,
                executed=spec.executed,
                result_excerpt=spec.result_excerpt,
            )
        )
    return entries


def _read_entries(path: Path) -> list[dict[str, Any]]:
    text = path.read_text(encoding="utf-8")
    return [json.loads(line) for line in text.split("\n") if line]


def _write_entries(path: Path, entries: list[dict[str, Any]]) -> None:
    path.write_text(
        "".join(canonical_json(entry) + "\n" for entry in entries), encoding="utf-8"
    )


def _mutate(field: str, value: Any) -> Any:
    """Return a value guaranteed to differ from ``value`` for ``field``."""
    if field == "v":
        return 2
    if field == "seq":
        return value + 1 if isinstance(value, int) else -1
    if field == "ts":
        if value == "1999-12-31T23:59:59Z":
            return "2000-01-01T00:00:00Z"
        return "1999-12-31T23:59:59Z"
    if field == "decision":
        return next(
            decision for decision in ("allow", "deny", "require_approval") if decision != value
        )
    if field in ("hash", "prev_hash", "args_hash"):
        first = "1" if value[0] != "1" else "2"
        return first + value[1:]
    if field == "args_redacted":
        return {"tampered": True} if value != {"tampered": True} else {"tampered": False}
    if field == "reasons":
        return [*value, "tampered.reason"] if isinstance(value, list) else ["tampered.reason"]
    if field == "taint_sources":
        return [*value, "tampered#source"] if isinstance(value, list) else ["tampered#source"]
    if field == "approval":
        if isinstance(value, dict):
            flipped = dict(value)
            flipped["granted"] = not bool(flipped.get("granted", False))
            return flipped
        return {"required": True, "granted": False, "approver": None}
    if field == "executed":
        return not value
    if field == "result_excerpt":
        return None if value is not None else "tampered excerpt"
    # session / tool / call_id are non-empty strings.
    return value + "\u2713" if isinstance(value, str) else "tampered"


def _unique_path(tmp_path: Path) -> Path:
    return tmp_path / f"ledger-{uuid.uuid4().hex}.jsonl"


@settings(max_examples=60, deadline=None)
@given(specs=entry_specs())
def test_random_ledger_verifies_and_chains(
    tmp_path_factory: pytest.TempPathFactory, specs: list[EntrySpec]
) -> None:
    path = _unique_path(tmp_path_factory.getbasetemp())
    written = _write_ledger(path, specs)
    report = verify_file(path)
    assert report.ok is True, report.errors
    assert report.count == len(specs)
    assert report.errors == ()
    assert report.last_hash == written[-1]["hash"]
    stored = _read_entries(path)
    assert stored == written
    previous = "0" * 64
    for index, (entry, spec) in enumerate(zip(stored, specs, strict=True)):
        assert entry["seq"] == index
        assert entry["prev_hash"] == previous
        assert entry["hash"] == sha256_hex(
            canonical_json({key: value for key, value in entry.items() if key != "hash"})
        )
        assert entry["decision"] == str(spec.decision)
        assert entry["tool"] == spec.tool
        assert entry["call_id"] == spec.call_id
        assert entry["reasons"] == list(spec.reason_codes)
        assert entry["args_hash"] == sha256_hex(canonical_json(spec.args))
        assert entry["taint_sources"] == sorted({match.source_id for match in spec.matches})
        assert entry["approval"] == {
            "required": spec.approval.required,
            "granted": spec.approval.granted,
            "approver": spec.approval.approver,
        }
        previous = entry["hash"]


@settings(max_examples=80, deadline=None)
@given(selection=ledger_selection())
def test_any_single_field_mutation_without_rehash_is_detected(
    tmp_path_factory: pytest.TempPathFactory, selection: tuple[list[EntrySpec], int, str]
) -> None:
    specs, target, field = selection
    path = _unique_path(tmp_path_factory.getbasetemp())
    _write_ledger(path, specs)
    assert verify_file(path).ok is True
    entries = _read_entries(path)
    original = entries[target][field]
    mutated = _mutate(field, original)
    assert mutated != original
    entries[target][field] = mutated
    _write_entries(path, entries)
    report = verify_file(path)
    assert report.ok is False
    assert report.errors
    assert any(error.startswith(f"seq {target}: ") for error in report.errors), report.errors


@settings(max_examples=60, deadline=None)
@given(specs=entry_specs())
def test_unicode_tools_calls_sessions_and_args_round_trip(
    tmp_path_factory: pytest.TempPathFactory, specs: list[EntrySpec]
) -> None:
    path = _unique_path(tmp_path_factory.getbasetemp())
    session = "scénario:日本語:✓"
    entries = _write_ledger(path, specs, session=session)
    assert verify_file(path).ok is True
    assert _read_entries(path) == entries
    for entry, spec in zip(entries, specs, strict=True):
        assert entry["session"] == session
        assert entry["tool"] == spec.tool
        assert entry["call_id"] == spec.call_id
        # Short SAFE_TEXT args cannot contain canary markers and are under the
        # truncation limit, so they round-trip verbatim unless a generated
        # match happens to cover a valid span in that arg.
        for key, value in spec.args.items():
            if isinstance(value, str):
                matched = any(
                    m.arg == key and 0 <= m.start < m.end <= len(value)
                    for m in spec.matches
                )
                if matched:
                    assert "[REDACTED:" in entry["args_redacted"][key]
                else:
                    assert entry["args_redacted"][key] == value


@settings(max_examples=120, deadline=None)
@given(value=JSON_VALUE)
def test_canonical_json_is_idempotent_and_key_order_independent(value: Any) -> None:
    text = canonical_json(value)
    assert canonical_json(json.loads(text)) == text
    if isinstance(value, dict):
        reversed_dict = dict(reversed(list(value.items())))
        assert canonical_json(reversed_dict) == text
        assert sha256_hex(canonical_json(reversed_dict)) == sha256_hex(text)
