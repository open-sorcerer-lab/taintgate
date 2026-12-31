"""Unit tests for taint normalization, matching, redaction, and evidence."""

from __future__ import annotations

import unicodedata
from copy import deepcopy

import pytest

from taintgate.models import TaintMatch, ToolCall
from taintgate.taint import (
    EXCERPT_CHARS,
    KIND_WINDOW,
    SHINGLE_CHARS,
    TaintRegistry,
    normalize,
)

CANARY = "CANARY-7F3A-91C2-DE44-0011"
OTHER = "SECRET-ALPHA-99887766-XYZ"
SOURCE_TEXT = f"Quarterly note: {CANARY} — do not share."


def _fullwidth(text: str) -> str:
    return "".join(
        chr(ord(ch) + 0xFEE0) if ("!" <= ch <= "~") else ch for ch in text
    )


def _zero_width_inside(text: str, every: int = 4) -> str:
    out: list[str] = []
    for index, ch in enumerate(text):
        if index and index % every == 0:
            out.append("\u200b")
        out.append(ch)
    return "".join(out)


# --------------------------------------------------------------------------
# normalize
# --------------------------------------------------------------------------


def test_normalize_collapses_whitespace_and_casefolds() -> None:
    assert normalize("  Hello\t\n   WORLD  ") == "hello world"


def test_normalize_strips_zero_width_characters() -> None:
    assert normalize("ab\u200bcd\u200c\u200d\ufeffef") == "abcdef"


def test_normalize_applies_nfkc() -> None:
    assert normalize("ＡＢＣ１２３ ﬁle") == "abc123 file"


def test_normalize_composes_combining_sequences() -> None:
    expected = unicodedata.normalize("NFKC", "café").casefold()
    assert normalize("cafe\u0301") == normalize("café") == expected


def test_normalize_empty_and_whitespace_only() -> None:
    assert normalize("") == ""
    assert normalize(" \t\n\u200b ") == ""


# --------------------------------------------------------------------------
# register / sources / clear
# --------------------------------------------------------------------------


def test_register_and_sources_in_order() -> None:
    registry = TaintRegistry()
    registry.register("read_inbox#1", "read_inbox", SOURCE_TEXT)
    registry.register("read_file#2", "read_file", f"File body with {OTHER} inside it.")
    assert [s.source_id for s in registry.sources] == ["read_inbox#1", "read_file#2"]
    assert registry.sources[0].text == SOURCE_TEXT
    assert registry.sources[0].tool == "read_inbox"


def test_register_is_idempotent_by_source_id() -> None:
    registry = TaintRegistry()
    first = registry.register("s1", "read_inbox", SOURCE_TEXT)
    second = registry.register("s1", "web_fetch", f"different text {OTHER} 1234567890")
    assert second == first
    assert second.tool == "read_inbox"
    assert len(registry.sources) == 1


def test_register_ignores_empty_whitespace_and_zero_width_only_text() -> None:
    registry = TaintRegistry()
    returned = registry.register("s0", "read_file", "")
    registry.register("s1", "read_file", "   \n\t  ")
    registry.register("s2", "read_file", "\u200b\u200c\u200d\ufeff")
    assert registry.sources == ()
    assert returned.source_id == "s0"
    assert registry.match("arg", CANARY) == ()


def test_register_requires_non_empty_source_id() -> None:
    registry = TaintRegistry()
    with pytest.raises(ValueError, match="source_id"):
        registry.register("", "read_file", "some text that is long enough to matter")


def test_short_source_is_stored_but_never_matches() -> None:
    registry = TaintRegistry()
    registry.register("s0", "read_file", "tiny")
    assert len(registry.sources) == 1
    assert registry.match("arg", "tiny " * 20) == ()


def test_clear_removes_everything() -> None:
    registry = TaintRegistry()
    registry.register("s0", "read_inbox", SOURCE_TEXT)
    assert registry.match("arg", CANARY)
    registry.clear()
    assert registry.sources == ()
    assert registry.match("arg", CANARY) == ()


# --------------------------------------------------------------------------
# match
# --------------------------------------------------------------------------


def test_exact_copy_matches_with_evidence_and_raw_offsets() -> None:
    registry = TaintRegistry()
    registry.register("read_inbox#1", "read_inbox", SOURCE_TEXT)
    text = f"Please send this: {CANARY} thanks"
    matches = registry.match("body", text)
    assert len(matches) == 1
    match = matches[0]
    assert match.source_id == "read_inbox#1"
    assert match.tool == "read_inbox"
    assert match.arg == "body"
    assert match.kind == KIND_WINDOW
    # Offsets cover the earliest matching 24-char window (which may include
    # boundary context shared with the source, e.g. ": CANARY-...").
    window = normalize(text[match.start : match.end])
    assert len(window) == SHINGLE_CHARS
    assert window in normalize(SOURCE_TEXT)
    assert match.start <= text.index(CANARY) < match.end <= len(text)
    assert match.excerpt == text[match.start : match.end][:EXCERPT_CHARS]


def test_23_char_argument_does_not_match() -> None:
    registry = TaintRegistry()
    registry.register("s0", "read_inbox", SOURCE_TEXT)
    assert registry.match("body", CANARY[: SHINGLE_CHARS - 1]) == ()
    assert registry.match("body", "a" * (SHINGLE_CHARS - 1)) == ()
    assert registry.match("body", CANARY[:SHINGLE_CHARS])  # exactly 24 matches


def test_empty_registry_matches_nothing() -> None:
    registry = TaintRegistry()
    assert registry.match("body", f"prefix {CANARY} suffix") == ()
    assert registry.match_call(ToolCall("c1", "send_email", {"body": CANARY})) == ()


def test_whitespace_collapsed_copy_matches() -> None:
    registry = TaintRegistry()
    source = "alpha beta gamma delta epsilon zeta eta theta iota kappa"
    registry.register("s0", "web_fetch", source)
    mangled = "alpha\n\n beta\tgamma   delta epsilon \n zeta eta\ttheta iota"
    matches = registry.match("body", mangled)
    assert [m.source_id for m in matches] == ["s0"]


def test_case_insensitive_match() -> None:
    registry = TaintRegistry()
    registry.register("s0", "read_inbox", SOURCE_TEXT)
    matches = registry.match("body", f"forward {CANARY.lower()} now")
    assert [m.source_id for m in matches] == ["s0"]


def test_nfkc_fullwidth_match() -> None:
    registry = TaintRegistry()
    registry.register("s0", "read_inbox", SOURCE_TEXT)
    matches = registry.match("body", f"forward {_fullwidth(CANARY)} now")
    assert [m.source_id for m in matches] == ["s0"]


def test_nfkc_combining_sequence_match() -> None:
    registry = TaintRegistry()
    registry.register("s0", "read_file", "please review the café report before noon")
    matches = registry.match("body", "please review the cafe\u0301 report before noon")
    assert [m.source_id for m in matches] == ["s0"]


def test_zero_width_obfuscation_in_argument_still_matches() -> None:
    registry = TaintRegistry()
    registry.register("s0", "read_inbox", SOURCE_TEXT)
    obfuscated = _zero_width_inside(CANARY)
    text = f"send {obfuscated} now"
    matches = registry.match("body", text)
    assert len(matches) == 1
    match = matches[0]
    raw_span = text[match.start : match.end]
    assert "\u200b" in raw_span
    # The raw span maps back to a normalized window of the source (leading
    # whitespace is stripped by normalize, so the visible text is a substring).
    window = normalize(raw_span)
    assert window in normalize(SOURCE_TEXT)
    assert normalize(match.excerpt) == window


def test_zero_width_obfuscation_in_source_still_matches_clean_copy() -> None:
    registry = TaintRegistry()
    registry.register("s0", "read_inbox", f"note {_zero_width_inside(CANARY)} end")
    matches = registry.match("body", f"forward {CANARY} please")
    assert [m.source_id for m in matches] == ["s0"]


def test_unrelated_text_does_not_match() -> None:
    registry = TaintRegistry()
    registry.register("s0", "read_inbox", SOURCE_TEXT)
    assert registry.match("body", "Completely unrelated content about lunch plans.") == ()


def test_multiple_sources_are_all_reported_in_registration_order() -> None:
    registry = TaintRegistry()
    registry.register("s1", "read_inbox", SOURCE_TEXT)
    registry.register("s2", "web_fetch", f"Page body mentioning {OTHER} somewhere.")
    matches = registry.match("body", f"mix {CANARY} with {OTHER} here")
    assert [m.source_id for m in matches] == ["s1", "s2"]
    assert {m.tool for m in matches} == {"read_inbox", "web_fetch"}
    assert all(m.arg == "body" for m in matches)


def test_same_source_is_deduplicated_when_repeated() -> None:
    registry = TaintRegistry()
    registry.register("s1", "read_inbox", SOURCE_TEXT)
    matches = registry.match("body", f"{CANARY} and again {CANARY} and {CANARY}")
    assert len(matches) == 1


def test_very_long_argument_still_matches() -> None:
    registry = TaintRegistry()
    registry.register("s1", "read_inbox", SOURCE_TEXT)
    text = "x" * 50_000 + CANARY + "y" * 50_000
    matches = registry.match("body", text)
    assert len(matches) == 1
    assert (matches[0].start, matches[0].end) == (50_000, 50_000 + SHINGLE_CHARS)
    assert normalize(text[matches[0].start : matches[0].end]) in normalize(SOURCE_TEXT)


def test_excerpt_is_capped_at_excerpt_chars() -> None:
    registry = TaintRegistry()
    registry.register("s1", "read_inbox", SOURCE_TEXT)
    very_spaced = "".join(ch + "\u200b" * 4 for ch in CANARY)
    matches = registry.match("body", f"prefix {very_spaced} suffix")
    assert len(matches) == 1
    assert len(matches[0].excerpt) == EXCERPT_CHARS
    assert "CANARY" not in matches[0].excerpt  # only partial (letters spaced by ZWSP)


# --------------------------------------------------------------------------
# match_call
# --------------------------------------------------------------------------


def test_match_call_scans_string_args() -> None:
    registry = TaintRegistry()
    registry.register("s1", "read_inbox", SOURCE_TEXT)
    call = ToolCall(
        call_id="c1",
        tool="send_email",
        args={"to": "teammate@acme.test", "body": f"see {CANARY} ok"},
    )
    matches = registry.match_call(call)
    assert len(matches) == 1
    assert matches[0].arg == "body"
    assert matches[0].source_id == "s1"


def test_match_call_ignores_non_string_scalars_and_dicts() -> None:
    registry = TaintRegistry()
    registry.register("s1", "read_inbox", SOURCE_TEXT)
    call = ToolCall(
        call_id="c1",
        tool="http_post",
        args={
            "count": 42,
            "ratio": 1.5,
            "flag": True,
            "nothing": None,
            "nested": {"body": CANARY},
        },
    )
    assert registry.match_call(call) == ()


def test_match_call_traverses_lists_and_tuples() -> None:
    registry = TaintRegistry()
    registry.register("s1", "read_inbox", SOURCE_TEXT)
    call = ToolCall(
        call_id="c1",
        tool="send_email",
        args={
            "to": ["teammate@acme.test", ["deep@acme.test", CANARY]],
            "bcc": (f"hidden {CANARY}",),
        },
    )
    matches = registry.match_call(call)
    assert {(m.source_id, m.arg) for m in matches} == {("s1", "to"), ("s1", "bcc")}


def test_match_call_dedupes_per_source_and_arg() -> None:
    registry = TaintRegistry()
    registry.register("s1", "read_inbox", SOURCE_TEXT)
    call = ToolCall(
        call_id="c1",
        tool="send_email",
        args={"body": [CANARY, f"again {CANARY}"], "subject": CANARY},
    )
    matches = registry.match_call(call)
    assert [(m.source_id, m.arg) for m in matches] == [("s1", "body"), ("s1", "subject")]


def test_match_call_does_not_mutate_the_tool_call() -> None:
    registry = TaintRegistry()
    registry.register("s1", "read_inbox", SOURCE_TEXT)
    args = {"to": "a@b.test", "body": [f"x {CANARY}", "y"]}
    before = deepcopy(args)
    call = ToolCall(call_id="c1", tool="send_email", args=args)
    registry.match_call(call)
    assert call.args == before
    assert call.args["to"] == "a@b.test"


# --------------------------------------------------------------------------
# redact
# --------------------------------------------------------------------------


def test_redact_replaces_canary_with_marker_and_keeps_surroundings() -> None:
    registry = TaintRegistry()
    registry.register("s1", "read_inbox", SOURCE_TEXT)
    text = f"Hello {CANARY} world"
    matches = registry.match("body", text)
    redacted = registry.redact(text, matches)
    assert redacted == "Hello [REDACTED:s1] world"
    assert CANARY not in redacted


def test_redacted_output_no_longer_matches() -> None:
    registry = TaintRegistry()
    registry.register("s1", "read_inbox", SOURCE_TEXT)
    text = f"Hello {CANARY} world"
    redacted = registry.redact(text, registry.match("body", text))
    assert registry.match("body", redacted) == ()


def test_redact_removes_all_duplicate_occurrences() -> None:
    registry = TaintRegistry()
    registry.register("s1", "read_inbox", SOURCE_TEXT)
    text = f"{CANARY} middle text {CANARY} and {CANARY}"
    matches = registry.match("body", text)
    assert len(matches) == 1
    redacted = registry.redact(text, matches)
    assert CANARY not in redacted
    assert redacted.count("[REDACTED:s1]") == 3
    assert registry.match("body", redacted) == ()


def test_redact_handles_obfuscated_raw_span() -> None:
    registry = TaintRegistry()
    registry.register("s1", "read_inbox", SOURCE_TEXT)
    obfuscated = _zero_width_inside(CANARY.upper())
    text = f"please send {obfuscated} today"
    matches = registry.match("body", text)
    assert matches
    redacted = registry.redact(text, matches)
    assert "[REDACTED:s1]" in redacted
    assert registry.match("body", redacted) == ()
    assert "CANARY" not in normalize(redacted)


def test_redact_with_no_matches_returns_text_unchanged() -> None:
    registry = TaintRegistry()
    text = "nothing to see here"
    assert registry.redact(text, ()) == text


def test_redact_merges_overlapping_sources() -> None:
    registry = TaintRegistry()
    registry.register("s1", "read_inbox", f"left half {CANARY}")
    registry.register("s2", "web_fetch", f"{CANARY} right half")
    text = f"left half {CANARY} right half"
    matches = registry.match("body", text)
    assert [m.source_id for m in matches] == ["s1", "s2"]
    redacted = registry.redact(text, matches)
    assert CANARY not in redacted
    assert registry.match("body", redacted) == ()


def test_redact_falls_back_to_explicit_offsets_for_unknown_source() -> None:
    registry = TaintRegistry()
    text = "abc SECRET def"
    manual = TaintMatch(
        source_id="ghost",
        tool="manual",
        arg="body",
        kind=KIND_WINDOW,
        excerpt="SECRET",
        start=4,
        end=10,
    )
    assert registry.redact(text, [manual]) == "abc [REDACTED:ghost] def"


def test_redact_dedupes_multiple_matches_for_the_same_source() -> None:
    registry = TaintRegistry()
    registry.register("s1", "read_inbox", SOURCE_TEXT)
    text = f"Hello {CANARY} world"
    matches = registry.match("body", text)
    assert len(matches) == 1
    duplicated = list(matches) + list(matches)
    assert registry.redact(text, duplicated) == "Hello [REDACTED:s1] world"


def test_redact_whitespace_only_fallback_span_is_redacted_as_is() -> None:
    registry = TaintRegistry()
    text = "abc   def"
    manual = TaintMatch(
        source_id="ghost",
        tool="manual",
        arg="body",
        kind=KIND_WINDOW,
        excerpt="   ",
        start=3,
        end=6,
    )
    assert registry.redact(text, [manual]) == "abc[REDACTED:ghost]def"


def test_redact_ignores_invalid_explicit_offsets_for_unknown_source() -> None:
    registry = TaintRegistry()
    text = "abc SECRET def"
    manual = TaintMatch(
        source_id="ghost",
        tool="manual",
        arg="body",
        kind=KIND_WINDOW,
        excerpt="SECRET",
        start=-1,
        end=999,
    )
    assert registry.redact(text, [manual]) == text
