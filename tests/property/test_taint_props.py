"""Property-based tests for taint matching invariants (Phase 1)."""

from __future__ import annotations

from hypothesis import assume, given, settings
from hypothesis import strategies as st

from taintgate.models import ToolCall
from taintgate.taint import (
    SHINGLE_CHARS,
    TaintRegistry,
    normalize,
)

# Printable alphabet without the redaction marker characters ([ ] : 0-9) used
# by the redact property so that injected markers can never form a window that
# matches a generated source.
ALPHA = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ -_.,!?"
WORDS = [
    "quarterly",
    "report",
    "invoice",
    "urgent",
    "meeting",
    "notes",
    "budget",
    "secret",
    "project",
    "update",
    "please",
    "review",
]


@settings(max_examples=120, deadline=None)
@given(text=st.text(alphabet=ALPHA, min_size=36, max_size=200))
def test_p1_any_registered_text_with_len_ge_window_matches_itself(text: str) -> None:
    assume(len(normalize(text)) >= SHINGLE_CHARS)
    registry = TaintRegistry()
    registry.register("s0", "read_file", text)
    matches = registry.match("arg", text)
    assert any(m.source_id == "s0" for m in matches)


@settings(max_examples=80, deadline=None)
@given(
    first=st.uuids(),
    second=st.uuids(),
    words=st.lists(st.sampled_from(WORDS), max_size=8),
)
def test_p2_unrelated_random_texts_never_match(first, second, words) -> None:
    assume(str(first) != str(second))
    source = f"source-{first}-{'-'.join(words)}-end"
    argument = f"argument-{second}-other-content"
    registry = TaintRegistry()
    registry.register("s0", "read_inbox", source)
    assert registry.match("arg", argument) == ()


@settings(max_examples=150, deadline=None)
@given(
    source_a=st.text(alphabet=ALPHA, min_size=1, max_size=100),
    source_b=st.text(alphabet=ALPHA, min_size=1, max_size=100),
    argument=st.text(alphabet=ALPHA, max_size=200),
)
def test_p3_adding_sources_never_removes_existing_matches(
    source_a: str, source_b: str, argument: str
) -> None:
    base = TaintRegistry()
    base.register("a", "read_inbox", source_a)
    extended = TaintRegistry()
    extended.register("a", "read_inbox", source_a)
    extended.register("b", "web_fetch", source_b)

    call = ToolCall(call_id="c1", tool="send_email", args={"body": argument})
    base_ids = {m.source_id for m in base.match_call(call)}
    extended_ids = {m.source_id for m in extended.match_call(call)}
    assert base_ids <= extended_ids


@settings(max_examples=100, deadline=None)
@given(text=st.text(max_size=300))
def test_p4_match_never_raises_on_arbitrary_unicode(text: str) -> None:
    registry = TaintRegistry()
    registry.register("s0", "read_file", "source text long enough for windows 1234567890")
    result = registry.match("arg", text)
    assert isinstance(result, tuple)
    assert isinstance(normalize(text), str)


@settings(max_examples=150, deadline=None)
@given(
    source=st.text(alphabet=ALPHA, min_size=36, max_size=80),
    prefix=st.text(alphabet=ALPHA, max_size=20),
    suffix=st.text(alphabet=ALPHA, max_size=20),
)
def test_p5_redact_removes_all_matches(source: str, prefix: str, suffix: str) -> None:
    assume(len(normalize(source)) >= SHINGLE_CHARS)
    registry = TaintRegistry()
    registry.register("s0", "read_file", source)
    text = prefix + source + suffix
    matches = registry.match("arg", text)
    assert matches
    redacted = registry.redact(text, matches)
    assert "[REDACTED:s0]" in redacted
    assert registry.match("arg", redacted) == ()


@settings(max_examples=100, deadline=None)
@given(
    source=st.text(alphabet=ALPHA, min_size=1, max_size=80),
    wrapper=st.text(alphabet=ALPHA, max_size=30),
)
def test_p6_match_is_deterministic(source: str, wrapper: str) -> None:
    registry = TaintRegistry()
    registry.register("s0", "read_file", source)
    text = f"{wrapper} {source} {wrapper}"
    first = registry.match("arg", text)
    second = registry.match("arg", text)
    assert first == second
    call_matches = registry.match_call(ToolCall(call_id="c", tool="t", args={"arg": text}))
    assert call_matches == first
