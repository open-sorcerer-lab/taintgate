"""Taint tracking: provenance matching with explainable evidence.

Model
-----
Every output of an untrusted tool is registered as a :class:`TaintSource`.
A tool-call argument is considered tainted when its normalized text contains a
contiguous window of ``SHINGLE_CHARS`` (24) characters that also occurs in a
registered source's normalized text.

Normalization order: Unicode NFKC, strip zero-width characters
(U+200B..U+200D, U+FEFF), casefold, collapse whitespace runs to one space,
strip leading/trailing whitespace.

Decoded views
-------------
Encoded copies are caught by scanning decoded views of each argument with the
same 24-character window rule, in this order (the first hit for a source wins):

1. ``window24`` — the raw argument (always scanned);
2. ``percent`` — URL percent-decoding (:func:`urllib.parse.unquote`);
3. ``html`` — HTML entity unescaping (:func:`html.unescape`);
4. ``base64`` — every base64-looking block
   (``[A-Za-z0-9+/]{16,}={0,2}``) that decodes strictly and whose UTF-8
   decoding (lossy) is mostly printable text.

Decoded views never raise on malformed input. Raw matches report exact raw
offsets; decoded-view matches report the raw span they cover (the base64 block)
or the whole argument for percent/HTML views, so redaction removes the encoded
copy instead of leaking it.

Offsets
-------
Normalization can change lengths (casefold expansions, whitespace collapse,
zero-width removal). ``_normalize_with_spans`` therefore returns, for every
normalized character, the half-open raw-text range of the source cluster it
came from. A matched normalized window ``[p, p + SHINGLE_CHARS)`` maps back to
the raw range ``[starts[p], ends[p + SHINGLE_CHARS - 1])``. This is how
:class:`TaintMatch` reports raw offsets and how :meth:`TaintRegistry.redact`
removes obfuscated copies.
"""

from __future__ import annotations

import base64
import binascii
import html
import re
import unicodedata
from collections.abc import Iterator, Sequence
from typing import Any
from urllib.parse import unquote

from taintgate.models import TaintMatch, TaintSource, ToolCall

SHINGLE_CHARS = 24
EXCERPT_CHARS = 60
KIND_WINDOW = "window24"
KIND_PERCENT = "percent"
KIND_HTML = "html"
KIND_BASE64 = "base64"
REDACTION_TEMPLATE = "[REDACTED:{source_id}]"

_ZERO_WIDTH = frozenset("\u200b\u200c\u200d\ufeff")
_BASE64_BLOCK_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
_ASCII_WORD_RE = re.compile(r"\S+")
_MIN_PRINTABLE_RATIO = 0.85


def _ascii_window_span(text: str, hit: int, length: int) -> tuple[int, int]:
    """Map normalized window ``[hit, hit + length)`` of ASCII ``text`` to raw offsets.

    Matches :func:`_normalize_ascii_with_spans` without allocating per-character
    offset arrays.
    """
    pos = 0
    raw_start = -1
    end_idx = hit + length - 1
    prev_end = -1
    for match in _ASCII_WORD_RE.finditer(text):
        s, e = match.span()
        if prev_end >= 0:
            if pos == hit:
                raw_start = prev_end
            if pos == end_idx:
                return raw_start, s
            pos += 1
        wlen = e - s
        if raw_start < 0 and hit < pos + wlen:
            raw_start = s + (hit - pos)
        if end_idx < pos + wlen:
            return raw_start, s + (end_idx - pos) + 1
        pos += wlen
        prev_end = e
    raise AssertionError("window out of bounds for normalized ASCII text")  # pragma: no cover


def _normalize_ascii_with_spans(text: str) -> tuple[str, list[int], list[int]]:
    """Fast path for ASCII text: NFKC is identity, casefold is ASCII lowercase.

    Produces exactly the same result as the general cluster loop (ASCII has no
    combining marks or zero-width characters).
    """
    chars: list[str] = []
    starts: list[int] = []
    ends: list[int] = []
    space_start = -1
    space_end = -1
    for i, ch in enumerate(text):
        if ch.isspace():
            if chars:
                if space_start < 0:
                    space_start = i
                space_end = i + 1
            continue
        if space_start >= 0:
            chars.append(" ")
            starts.append(space_start)
            ends.append(space_end)
            space_start = -1
            space_end = -1
        if "A" <= ch <= "Z":
            chars.append(chr(ord(ch) + 32))
        else:
            chars.append(ch)
        starts.append(i)
        ends.append(i + 1)
    return "".join(chars), starts, ends


def _normalize_with_spans(text: str) -> tuple[str, list[int], list[int]]:
    """Normalize ``text`` and map each normalized char to a raw-text range.

    Returns ``(normalized, starts, ends)`` where ``normalized[k]`` came from
    raw text ``text[starts[k]:ends[k]]``. Characters are processed in
    base+combining-mark clusters so NFKC composes across combining sequences;
    zero-width characters are skipped; whitespace runs collapse to one space
    and leading/trailing whitespace is dropped.

    NFKC is applied per base+combining-mark cluster (not across clusters), so
    cross-cluster compositions such as decomposed Hangul Jamo are not merged.
    ASCII text takes an equivalent linear fast path.
    """
    if text.isascii():
        return _normalize_ascii_with_spans(text)
    chars: list[str] = []
    starts: list[int] = []
    ends: list[int] = []
    n = len(text)
    i = 0
    while i < n:
        if text[i] in _ZERO_WIDTH:
            i += 1
            continue
        # Collect a base character plus any following combining marks
        # (zero-width characters inside the cluster are skipped).
        j = i + 1
        while j < n:
            cj = text[j]
            if cj in _ZERO_WIDTH:
                j += 1
                continue
            if unicodedata.combining(cj):
                j += 1
                continue
            break
        raw_cluster = "".join(c for c in text[i:j] if c not in _ZERO_WIDTH)
        transformed = unicodedata.normalize("NFKC", raw_cluster).casefold()
        for tc in transformed:
            if tc.isspace():
                if not chars:
                    # Drop leading whitespace.
                    continue
                if chars[-1] == " ":
                    # Extend the existing collapsed space to cover this cluster.
                    ends[-1] = j
                else:
                    chars.append(" ")
                    starts.append(i)
                    ends.append(j)
            else:
                chars.append(tc)
                starts.append(i)
                ends.append(j)
        i = j
    # Drop trailing whitespace.
    while chars and chars[-1] == " ":
        chars.pop()
        starts.pop()
        ends.pop()
    return "".join(chars), starts, ends


def normalize(text: str) -> str:
    """Return the canonical form of ``text`` used for taint matching."""
    if not text:
        return ""
    if text.isascii():
        # ASCII NFKC is identity and ASCII casefold equals ASCII lower;
        # str.split() collapses and strips all ASCII whitespace at C speed.
        return " ".join(text.lower().split())
    return _normalize_with_spans(text)[0]


def _window_set(normalized: str) -> frozenset[str]:
    """All contiguous ``SHINGLE_CHARS``-length windows of ``normalized``."""
    if len(normalized) < SHINGLE_CHARS:
        return frozenset()
    limit = len(normalized) - SHINGLE_CHARS + 1
    return frozenset(normalized[i : i + SHINGLE_CHARS] for i in range(limit))


def _first_hit_index(normalized: str, windows: frozenset[str]) -> int | None:
    """Return the first window start in ``normalized`` that is in ``windows``."""
    if not windows or len(normalized) < SHINGLE_CHARS:
        return None
    limit = len(normalized) - SHINGLE_CHARS + 1
    for i in range(limit):
        if normalized[i : i + SHINGLE_CHARS] in windows:
            return i
    return None


def _scan_raw_spans(
    normalized: str,
    starts: Sequence[int],
    ends: Sequence[int],
    windows: frozenset[str],
) -> list[tuple[int, int]]:
    """All raw-text spans matching ``windows``, merged where they overlap."""
    if not windows or len(normalized) < SHINGLE_CHARS:
        return []
    spans: list[tuple[int, int]] = []
    limit = len(normalized) - SHINGLE_CHARS + 1
    for i in range(limit):
        if normalized[i : i + SHINGLE_CHARS] in windows:
            s = starts[i]
            e = ends[i + SHINGLE_CHARS - 1]
            if spans and s <= spans[-1][1]:
                if e > spans[-1][1]:
                    spans[-1] = (spans[-1][0], e)
            else:
                spans.append((s, e))
    return spans


def _iter_strings(value: Any) -> Iterator[str]:
    """Yield string values from ``value``, traversing nested lists/tuples."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _iter_strings(item)


def _is_text_char(ch: str) -> bool:
    """True for printable text, whitespace, or invisible format characters (Cf).

    Format characters (e.g. zero-width spaces) count as text-like so that a
    base64 payload obfuscated with them is still decoded and scanned; they are
    stripped by normalization anyway.
    """
    if ch == "\ufffd":
        return False
    if ch.isprintable() or ch in "\t\n\r":
        return True
    return unicodedata.category(ch) == "Cf"


def _printable_ratio(text: str) -> float:
    """Fraction of characters that look like text (replacement chars excluded)."""
    if not text:
        return 0.0
    printable = sum(1 for ch in text if _is_text_char(ch))
    return printable / len(text)


def _decode_base64_block(block: str) -> str | None:
    """Decode one base64-looking block, or return ``None`` if it is not text.

    Never raises: invalid characters/padding, empty output and mostly-binary
    decodings all return ``None``.
    """
    try:
        raw = base64.b64decode(block.encode("ascii"), validate=True)
    except (binascii.Error, ValueError):
        return None
    if not raw:
        return None
    decoded = raw.decode("utf-8", errors="replace")
    if _printable_ratio(decoded) < _MIN_PRINTABLE_RATIO:
        return None
    return decoded


class TaintRegistry:
    """Stores untrusted outputs and detects copies of them in arguments."""

    def __init__(self) -> None:
        self._sources: dict[str, TaintSource] = {}
        self._windows: dict[str, frozenset[str]] = {}

    @property
    def sources(self) -> tuple[TaintSource, ...]:
        """Registered sources in registration order."""
        return tuple(self._sources.values())

    def register(self, source_id: str, tool: str, text: str) -> TaintSource:
        """Register an untrusted tool output.

        Registration is idempotent by ``source_id``: a repeated id returns the
        already-registered source unchanged. Text that normalizes to the empty
        string (empty/whitespace/zero-width only) is ignored and not stored.
        Sources shorter than ``SHINGLE_CHARS`` are stored but can never match.
        """
        if not source_id:
            raise ValueError("source_id must be non-empty")
        existing = self._sources.get(source_id)
        if existing is not None:
            return existing
        source = TaintSource(source_id=source_id, tool=tool, text=text)
        normalized = normalize(text)
        if not normalized:
            return source
        self._sources[source_id] = source
        self._windows[source_id] = _window_set(normalized)
        return source

    def clear(self) -> None:
        """Remove all registered sources (intended for tests)."""
        self._sources.clear()
        self._windows.clear()

    def _match_decoded_views(
        self, arg_name: str, text: str, source_ids: Sequence[str]
    ) -> dict[str, TaintMatch]:
        """Scan percent, HTML and base64 views for sources not matched raw."""
        found: dict[str, TaintMatch] = {}
        remaining = list(source_ids)

        def record(kind: str, hit_ids: Sequence[str], start: int, end: int, raw: str) -> None:
            for source_id in hit_ids:
                source = self._sources[source_id]
                found[source_id] = TaintMatch(
                    source_id=source_id,
                    tool=source.tool,
                    arg=arg_name,
                    kind=kind,
                    excerpt=raw[:EXCERPT_CHARS],
                    start=start,
                    end=end,
                )

        def scan_view(kind: str, decoded: str, start: int, end: int, raw: str) -> None:
            nonlocal remaining
            if not remaining:
                return
            normalized = normalize(decoded)
            hits = [
                source_id
                for source_id in remaining
                if _first_hit_index(normalized, self._windows[source_id]) is not None
            ]
            if hits:
                record(kind, hits, start, end, raw)
                hit_set = set(hits)
                remaining = [source_id for source_id in remaining if source_id not in hit_set]

        percent = unquote(text)
        if percent != text:
            scan_view(KIND_PERCENT, percent, 0, len(text), text)
        if remaining:
            unescaped = html.unescape(text)
            if unescaped != text:
                scan_view(KIND_HTML, unescaped, 0, len(text), text)
        if remaining:
            for block_match in _BASE64_BLOCK_RE.finditer(text):
                if not remaining:
                    break
                block = block_match.group(0)
                decoded = _decode_base64_block(block)
                if decoded is None:
                    continue
                scan_view(KIND_BASE64, decoded, block_match.start(), block_match.end(), block)
        return found

    def match(self, arg_name: str, text: str) -> tuple[TaintMatch, ...]:
        """Return one match per source whose text overlaps ``text``.

        The raw view is scanned first (kind ``window24``); sources not matched
        there are checked against percent-decoded, HTML-unescaped and base64
        views (the first hit wins, in that order). The match covers the earliest
        matching window for that source and reports raw-text offsets
        (``start``/``end``, end exclusive) and a raw excerpt of at most
        ``EXCERPT_CHARS`` characters. Callers displaying excerpts must redact
        them.
        """
        if not self._sources or not text:
            return ()
        normalized = normalize(text)
        found: dict[str, TaintMatch] = {}
        is_ascii = text.isascii()
        if len(normalized) >= SHINGLE_CHARS:
            starts: Sequence[int] = ()
            ends: Sequence[int] = ()
            spans_ready = False
            for source_id, source in self._sources.items():
                hit = _first_hit_index(normalized, self._windows[source_id])
                if hit is None:
                    continue
                if is_ascii:
                    s, e = _ascii_window_span(text, hit, SHINGLE_CHARS)
                else:
                    if not spans_ready:
                        _, starts, ends = _normalize_with_spans(text)
                        spans_ready = True
                    s = starts[hit]
                    e = ends[hit + SHINGLE_CHARS - 1]
                found[source_id] = TaintMatch(
                    source_id=source.source_id,
                    tool=source.tool,
                    arg=arg_name,
                    kind=KIND_WINDOW,
                    excerpt=text[s:e][:EXCERPT_CHARS],
                    start=s,
                    end=e,
                )
        # Decoded views (percent, HTML, base64) can only shrink text, so an
        # argument shorter than one window cannot match in any decoded view.
        if len(text) >= SHINGLE_CHARS:
            unmatched = [source_id for source_id in self._sources if source_id not in found]
            if unmatched:
                found.update(self._match_decoded_views(arg_name, text, unmatched))
        return tuple(found[source_id] for source_id in self._sources if source_id in found)

    def match_call(self, call: ToolCall) -> tuple[TaintMatch, ...]:
        """Scan string arguments (and strings inside lists/tuples) of ``call``.

        Non-string scalars are skipped. Results are deduplicated per
        ``(source_id, arg_name)``; the first hit wins.
        """
        if not self._sources:
            return ()
        matches: list[TaintMatch] = []
        seen: set[tuple[str, str]] = set()
        for arg_name, value in call.args.items():
            for text in _iter_strings(value):
                for match in self.match(arg_name, text):
                    key = (match.source_id, match.arg)
                    if key in seen:
                        continue
                    seen.add(key)
                    matches.append(match)
        return tuple(matches)

    def redact(self, text: str, matches: Sequence[TaintMatch]) -> str:
        """Replace every occurrence of matched sources' windows in ``text``.

        Each replaced raw span becomes ``[REDACTED:<source_id>]``. All windows
        for each matched source are removed (not just the reported first hit),
        and overlapping spans are merged. Leading/trailing whitespace on a
        merged span is left in place so surrounding text keeps its spacing.
        If no registered windows are found in ``text``, the explicit
        ``match.start``/``match.end`` offsets are used as a fallback when they
        are valid.
        """
        if not text or not matches:
            return text
        ordered_ids: list[str] = []
        seen_ids: set[str] = set()
        explicit: dict[str, tuple[int, int]] = {}
        for match in matches:
            if match.source_id not in seen_ids:
                seen_ids.add(match.source_id)
                ordered_ids.append(match.source_id)
            if 0 <= match.start < match.end <= len(text):
                explicit.setdefault(match.source_id, (match.start, match.end))

        normalized, starts, ends = _normalize_with_spans(text)
        spans: list[tuple[int, int, str]] = []
        for source_id in ordered_ids:
            windows = self._windows.get(source_id, frozenset())
            source_spans = _scan_raw_spans(normalized, starts, ends, windows)
            if not source_spans:
                fallback = explicit.get(source_id)
                if fallback is not None:
                    source_spans = [fallback]
            spans.extend((s, e, source_id) for s, e in source_spans)
        if not spans:
            return text

        spans.sort(key=lambda item: (item[0], -item[1]))
        merged: list[tuple[int, int, str]] = []
        for s, e, source_id in spans:
            if merged and s < merged[-1][1]:
                prev_start, prev_end, prev_id = merged[-1]
                if e > prev_end:
                    merged[-1] = (prev_start, e, prev_id)
            else:
                merged.append((s, e, source_id))

        parts: list[str] = []
        cursor = 0
        for raw_s, raw_e, source_id in merged:
            s, e = raw_s, raw_e
            while s < e and text[s].isspace():
                s += 1
            while e > s and text[e - 1].isspace():
                e -= 1
            if s >= e:
                # The merged span is whitespace only; redact it as-is.
                s, e = raw_s, raw_e
            parts.append(text[cursor:s])
            parts.append(REDACTION_TEMPLATE.format(source_id=source_id))
            cursor = e
        parts.append(text[cursor:])
        return "".join(parts)


__all__ = [
    "EXCERPT_CHARS",
    "KIND_BASE64",
    "KIND_HTML",
    "KIND_PERCENT",
    "KIND_WINDOW",
    "REDACTION_TEMPLATE",
    "SHINGLE_CHARS",
    "TaintRegistry",
    "normalize",
]
