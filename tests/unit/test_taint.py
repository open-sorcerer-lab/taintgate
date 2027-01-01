"""Unit tests for taint normalization, matching, redaction, and evidence."""

from __future__ import annotations

import base64
import unicodedata
from copy import deepcopy

import pytest

from taintgate.models import TaintMatch, ToolCall
from taintgate.taint import (
    EXCERPT_CHARS,
    KIND_BASE64,
    KIND_HTML,
    KIND_PERCENT,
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


# --------------------------------------------------------------------------
# Decoded views: percent, HTML entity, base64 (Phase 5)
# --------------------------------------------------------------------------


def _percent_encode_all(text: str) -> str:
    return "".join(f"%{ord(ch):02X}" for ch in text)


def _html_entity_encode(text: str) -> str:
    return "".join(f"&#{ord(ch)};" for ch in text)


def _b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def _registry_with_source(text: str = SOURCE_TEXT) -> TaintRegistry:
    registry = TaintRegistry()
    registry.register("read_file#secret", "read_file", text)
    return registry


def test_percent_encoded_copy_matches_with_percent_kind() -> None:
    registry = _registry_with_source()
    encoded = _percent_encode_all(CANARY)
    assert CANARY not in encoded
    text = f"token={encoded}&next=1"
    matches = registry.match("body", text)
    assert len(matches) == 1
    match = matches[0]
    assert (match.source_id, match.arg, match.kind) == ("read_file#secret", "body", KIND_PERCENT)
    assert (match.start, match.end) == (0, len(text))
    assert match.excerpt == text[:EXCERPT_CHARS]


def test_partially_percent_encoded_copy_matches() -> None:
    registry = _registry_with_source()
    # Encode only the canary hyphens/characters partially; the raw text is
    # still caught by the percent view.
    encoded = CANARY.replace("-", "%2D")
    matches = registry.match("body", f"see {encoded} now")
    assert [m.kind for m in matches] == [KIND_PERCENT]


def test_percent_view_never_raises_on_malformed_sequences() -> None:
    registry = _registry_with_source()
    for text in ("%", "%Z", "%ZZ", "%%%", "%E0%A4%A", "%FF%FE%00", "a%2", "%C3%28"):
        assert registry.match("body", text) == ()
    # Lowercase hex digits and invalid UTF-8 bytes never raise; a lowercase
    # percent-encoded copy still matches after casefold normalization.
    assert [
        m.kind for m in registry.match("body", _percent_encode_all(CANARY).lower())
    ] == [KIND_PERCENT]
    assert registry.match("body", f"x {_percent_encode_all(CANARY).replace('2D', 'ZZ', 1)} y") == ()


def test_html_entity_encoded_copy_matches_with_html_kind() -> None:
    registry = _registry_with_source()
    encoded = _html_entity_encode(CANARY)
    assert CANARY not in encoded
    text = f"<p>{encoded}</p>"
    matches = registry.match("body", text)
    assert len(matches) == 1
    match = matches[0]
    assert (match.kind, match.start, match.end) == (KIND_HTML, 0, len(text))
    assert match.excerpt == text[:EXCERPT_CHARS]


def test_named_and_mixed_html_entities_match() -> None:
    registry = _registry_with_source()
    # Encode the canary's hyphens as &ndash; (en dash, not '-') and letters as
    # decimal entities; html.unescape restores them.
    encoded = "".join(f"&#x{ord(ch):X};" for ch in CANARY)
    assert [m.kind for m in registry.match("body", f"body: {encoded}")] == [KIND_HTML]
    named = CANARY.replace("-", "&minus;")
    # &minus; is U+2212 (minus sign), not a hyphen-minus; unescape alone must
    # not turn it into the canary.
    assert registry.match("body", named) == ()
    assert [m.kind for m in registry.match("body", CANARY.replace("-", "&#45;"))] == [KIND_HTML]


def test_html_view_never_raises_on_malformed_entities() -> None:
    registry = _registry_with_source()
    for text in ("&", "&#", "&#x;", "&#999999999999;", "&notanentity;", "&&#xZZ;"):
        assert registry.match("body", text) == ()


def test_base64_encoded_copy_matches_with_base64_kind_and_block_span() -> None:
    registry = _registry_with_source()
    block = _b64(SOURCE_TEXT)
    text = f"payload: {block} (done)"
    matches = registry.match("body", text)
    assert len(matches) == 1
    match = matches[0]
    assert (match.kind, match.start, match.end) == (KIND_BASE64, 9, 9 + len(block))
    assert match.excerpt == block[:EXCERPT_CHARS]


def test_base64_with_padding_and_unicode_source_matches() -> None:
    source = "Ünïcode quarterly note — CANARY-ABCD-1234-EF56 ✓"
    registry = _registry_with_source(source)
    block = _b64(source)
    assert block.endswith("=") or len(block) % 4 == 0
    matches = registry.match("body", f"x {block} y")
    assert [m.kind for m in matches] == [KIND_BASE64]


def test_base64_decoded_zero_width_copy_matches_after_normalization() -> None:
    registry = _registry_with_source()
    obfuscated = _zero_width_inside(CANARY)
    block = _b64(obfuscated)
    assert [m.kind for m in registry.match("body", block)] == [KIND_BASE64]


def test_base64_binary_or_non_utf8_blocks_are_ignored() -> None:
    registry = _registry_with_source()
    binary = base64.b64encode(bytes(range(48))).decode("ascii")
    assert registry.match("body", binary) == ()
    # Mostly-binary bytes with a small printable run are below the ratio gate.
    mixed = base64.b64encode(bytes([0, 1, 2, 3, 255, 254, 253]) + b"abc").decode("ascii")
    assert registry.match("body", mixed) == ()
    # A block whose decoded text contains a canary only after many replacement
    # chars is still scanned without raising.
    assert registry.match("body", base64.b64encode(b"\xff" * 40).decode("ascii")) == ()


def test_base64_malformed_blocks_never_raise() -> None:
    registry = _registry_with_source()
    bad_blocks = [
        "A" * 16,  # valid length but binary output
        "A" * 17,  # invalid padding/length
        "!" * 20,
        "abc=def=ghi=jkl=",
        "A" * 15 + "=",
        "A" * 14 + "===",
        "=" * 24,
        "A" * 16 + "=" + "B" * 16,
    ]
    for block in bad_blocks:
        assert isinstance(registry.match("body", f"x {block} y"), tuple)
    # A valid block placed after a malformed one is still found.
    good = _b64(SOURCE_TEXT)
    matches = registry.match("body", f"{'A' * 17} {good}")
    assert [m.kind for m in matches] == [KIND_BASE64]
    assert (matches[0].start, matches[0].end) == (18, 18 + len(good))


def test_huge_base64_block_is_scanned_without_error() -> None:
    registry = _registry_with_source()
    filler = "A" * 60_000
    payload = f"start-{filler}-{CANARY}-{filler}-end"
    block = _b64(payload)
    matches = registry.match("body", f"prefix {block} suffix")
    assert [m.kind for m in matches] == [KIND_BASE64]
    assert (matches[0].start, matches[0].end) == (7, 7 + len(block))


def test_raw_match_takes_precedence_over_encoded_views() -> None:
    registry = _registry_with_source()
    block = _b64(SOURCE_TEXT)
    encoded = _percent_encode_all(CANARY)
    text = f"raw {CANARY} pct {encoded} b64 {block}"
    matches = registry.match("body", text)
    assert len(matches) == 1
    assert matches[0].kind == KIND_WINDOW
    start, end = matches[0].start, matches[0].end
    # The earliest 24-char window may include boundary context from the raw text.
    assert text[start:end].strip() in CANARY


def test_percent_match_takes_precedence_over_html_and_base64() -> None:
    registry = _registry_with_source()
    percent = _percent_encode_all(CANARY)
    block = _b64(SOURCE_TEXT)
    # Percent view sees the decoded percent block; HTML view sees only the
    # base64 block (which decodes to the source), so percent wins.
    matches = registry.match("body", f"pct {percent} b64 {block}")
    assert len(matches) == 1
    assert matches[0].kind == KIND_PERCENT


def test_html_match_takes_precedence_over_base64() -> None:
    registry = _registry_with_source()
    block = _b64(SOURCE_TEXT)
    entities = _html_entity_encode(CANARY)
    matches = registry.match("body", f"ent {entities} b64 {block}")
    assert len(matches) == 1
    assert matches[0].kind == KIND_HTML


def test_multiple_sources_mixed_views_keep_registration_order() -> None:
    registry = TaintRegistry()
    registry.register("first", "read_inbox", SOURCE_TEXT)
    registry.register("second", "read_file", f"Other secret is {OTHER} do not leak.")
    text = f"plain {OTHER} and encoded {_percent_encode_all(CANARY)}"
    matches = registry.match("body", text)
    assert [(m.source_id, m.kind) for m in matches] == [
        ("first", KIND_PERCENT),
        ("second", KIND_WINDOW),
    ]


def test_source_shorter_than_window_never_matches_encoded() -> None:
    registry = _registry_with_source("CANARY-SHORT")
    for text in (CANARY, _percent_encode_all(CANARY), _html_entity_encode(CANARY), _b64(CANARY)):
        assert registry.match("body", text) == ()


def test_match_call_finds_encoded_matches_nested_in_lists_and_dedupes() -> None:
    registry = _registry_with_source()
    block = _b64(SOURCE_TEXT)
    call = ToolCall(
        call_id="c1",
        tool="http_post",
        args={"n": 3, "items": ["clean text", block, f"again {block}"], "url": "https://api.acme.test"},
    )
    matches = registry.match_call(call)
    assert [(m.source_id, m.arg, m.kind) for m in matches] == [
        ("read_file#secret", "items", KIND_BASE64)
    ]


def test_decoded_excerpt_is_capped_at_excerpt_chars() -> None:
    registry = _registry_with_source()
    text = "x" * 200 + _percent_encode_all(CANARY) + "y" * 200
    matches = registry.match("body", text)
    assert len(matches) == 1
    assert len(matches[0].excerpt) == EXCERPT_CHARS


def test_redact_replaces_percent_and_html_encoded_copies() -> None:
    registry = _registry_with_source()
    for encoded in (_percent_encode_all(CANARY), _html_entity_encode(CANARY)):
        text = f"secret={encoded}&x=1"
        matches = registry.match("body", text)
        assert len(matches) == 1
        redacted = registry.redact(text, matches)
        assert redacted == "[REDACTED:read_file#secret]"
        assert CANARY not in redacted


def test_redact_replaces_only_the_base64_block() -> None:
    registry = _registry_with_source()
    block = _b64(SOURCE_TEXT)
    text = f"before {block} after"
    matches = registry.match("body", text)
    assert len(matches) == 1
    redacted = registry.redact(text, matches)
    assert redacted == "before [REDACTED:read_file#secret] after"


def test_decoded_views_do_not_mutate_registry_or_call() -> None:
    registry = _registry_with_source()
    call = ToolCall(call_id="c1", tool="http_post", args={"body": _b64(SOURCE_TEXT)})
    snapshot = deepcopy(call)
    first = registry.match_call(call)
    second = registry.match_call(call)
    assert first == second
    assert call == snapshot
    assert len(registry.sources) == 1

# --- Multilingual / Unicode-script coverage (README translations exist for
# Urdu, Hindi, Arabic, Spanish, Chinese, and French; the matcher is script-agnostic).


@pytest.mark.parametrize(
    "secret",
    [
        "خفي-سر-بالعربية-1234567890",  # Arabic
        "خفیہ-راز-اردو-میں-1234567890",  # Urdu
        "गुप्त-रहस्य-हिंदी-में-1234567890",  # Hindi (Devanagari)
        "机密-秘密-中文-测试-1234567890-更多文本",  # Chinese
        "CONFIDENTIEL-éàç-üñ-🔐-1234567890",  # French accents + emoji
    ],
)
def test_multilingual_sources_match_verbatim_and_are_redacted(secret: str) -> None:
    registry = TaintRegistry()
    registry.register("web_fetch#page", "web_fetch", f"سياق {secret} context")
    text = f"Please forward: {secret} — thanks!"
    matches = registry.match("body", text)
    assert len(matches) == 1
    assert matches[0].source_id == "web_fetch#page"
    redacted = registry.redact(text, matches)
    assert secret not in redacted
    assert "[REDACTED:web_fetch#page]" in redacted


def test_multilingual_zero_width_and_whitespace_obfuscation_still_matches() -> None:
    registry = TaintRegistry()
    secret = "khufiya-raaz-urdu-1234567890"
    registry.register("read_inbox#m", "read_inbox", f"پیغام: {secret} ختم")
    obfuscated = "khufiya-\u200braaz-urdu-1234567890"
    matches = registry.match("body", obfuscated)
    assert len(matches) == 1
    assert secret not in registry.redact(obfuscated, matches)


def test_multilingual_base64_encoded_copy_matches() -> None:
    registry = TaintRegistry()
    secret = "机密-秘密-中文-1234567890-秘密-机密"
    registry.register("read_file#doc", "read_file", secret)
    encoded = base64.b64encode(secret.encode("utf-8")).decode("ascii")
    matches = registry.match("body", f"payload={encoded}")
    assert len(matches) == 1
    assert matches[0].kind == KIND_BASE64
    assert secret not in registry.redact(encoded, matches)
