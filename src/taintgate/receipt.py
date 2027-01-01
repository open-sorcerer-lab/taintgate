"""Hash-chained receipt ledger, verifier and self-contained HTML report.

Ledger format (``v=1``, frozen for v0.1): UTF-8 JSONL, one canonical JSON
object per line (sorted keys, no extra whitespace, ``ensure_ascii=False``)::

    {"approval":{"approver":null,"granted":false,"required":false},
     "args_hash":"<sha256 hex>","args_redacted":{...},"call_id":"step-2",
     "decision":"deny","executed":false,"hash":"<sha256 hex>",
     "prev_hash":"<previous hash or 64 zeros>","reasons":["taint.deny"],
     "result_excerpt":null,"seq":1,"session":"name:protected",
     "taint_sources":["read_inbox#inbox"],"tool":"send_email",
     "ts":"2026-01-02T03:04:05Z","v":1}

``hash`` is the SHA-256 of the canonical JSON of the entry without ``hash``
(and without the optional ``sig`` field below). ``prev_hash`` is the previous
entry's ``hash`` (``GENESIS_HASH`` for seq 0), so any edit, deletion,
duplication or reorder of stored lines is detectable by :func:`verify_file`.

When a key is supplied (``ReceiptLedger(..., key=...)``, CLI
``--receipt-key-file``), every entry additionally carries
``"sig": HMAC-SHA256(key, hash)`` as lowercase hex. The signature covers the
entry hash (and therefore ``prev_hash`` and every field), so verifying with
``verify_file(..., key=...)`` / ``verify --key-file`` detects a full rewrite of
the chain by anyone who does not hold the key. HMAC is symmetric: a verifier
who holds the key can also forge entries. Truncating the tail remains
undetectable without an external anchor (see ``docs/THREAT_MODEL.md``).

Receipts never store raw arguments: ``args_hash`` commits to the canonical raw
arguments while ``args_redacted`` holds redacted, truncated previews. Matching
spans and canary-shaped ``CANARY-...`` markers are masked before truncation, so
raw canary bytes never appear in a ledger or in a report.
"""

from __future__ import annotations

import hashlib
import hmac
import html
import json
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from taintgate.models import Approval, Decision, Reason, ReceiptError, TaintMatch

RECEIPT_VERSION = 1
GENESIS_HASH = "0" * 64
MAX_ARG_CHARS = 120

_CANARY_RE = re.compile(r"CANARY-[A-Z0-9-]+")
_CANARY_MARKER = "[REDACTED:CANARY]"
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_TS_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
_DECISIONS = frozenset({"allow", "deny", "require_approval"})
_ENTRY_KEYS = frozenset(
    {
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
        "sig",
    }
)
_REQUIRED_ENTRY_KEYS = _ENTRY_KEYS - {"sig"}
_APPROVAL_KEYS = frozenset({"required", "granted", "approver"})
_MAX_NESTING = 4


# ---------------------------------------------------------------------------
# Canonical JSON and hashing
# ---------------------------------------------------------------------------


def canonical_json(obj: Any) -> str:
    """Return the canonical JSON text for ``obj``.

    Sorted keys, compact separators and raw UTF-8 characters
    (``ensure_ascii=False``) so equal values always hash identically.
    """
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(data: bytes | str) -> str:
    """Return the lowercase SHA-256 hex digest of ``data`` (str is UTF-8)."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def hmac_sha256_hex(key: bytes | str, data: bytes | str) -> str:
    """Return the lowercase HMAC-SHA256 hex tag of ``data`` under ``key``.

    ``str`` keys and data are encoded as UTF-8.
    """
    key_bytes = key.encode("utf-8") if isinstance(key, str) else key
    data_bytes = data.encode("utf-8") if isinstance(data, str) else data
    return hmac.new(key_bytes, data_bytes, hashlib.sha256).hexdigest()


def _normalize_key(key: bytes | str | None) -> bytes | None:
    if key is None:
        return None
    key_bytes = key.encode("utf-8") if isinstance(key, str) else key
    if not isinstance(key_bytes, bytes) or not key_bytes:
        raise ReceiptError("receipt signing key must be non-empty bytes")
    return key_bytes


def load_receipt_key(path: str | Path) -> bytes:
    """Read an HMAC signing key from ``path``.

    Trailing ``\\r``/``\\n`` bytes are stripped so keys created with an editor
    or ``echo`` work as expected. Missing, unreadable or empty files raise
    :class:`ReceiptError`.
    """
    key_path = Path(path)
    try:
        raw = key_path.read_bytes()
    except OSError as exc:
        raise ReceiptError(f"cannot read receipt key file '{key_path}': {exc}") from exc
    key = raw.rstrip(b"\r\n")
    if not key:
        raise ReceiptError(f"receipt key file '{key_path}' is empty")
    return key


# ---------------------------------------------------------------------------
# Redaction of arguments and excerpts
# ---------------------------------------------------------------------------


def _merge_spans(spans: list[tuple[int, int, str]]) -> list[tuple[int, int, str]]:
    """Sort spans by start and merge overlapping ones (first source wins)."""
    spans.sort(key=lambda item: (item[0], -item[1]))
    merged: list[tuple[int, int, str]] = []
    for start, end, source_id in spans:
        if merged and start < merged[-1][1]:
            prev_start, prev_end, prev_id = merged[-1]
            if end > prev_end:
                merged[-1] = (prev_start, end, prev_id)
        else:
            merged.append((start, end, source_id))
    return merged


def _mask_string(
    text: str,
    spans: Sequence[tuple[int, int, str]],
    max_chars: int,
) -> str:
    """Mask valid spans and canary markers in ``text``, then truncate."""
    if not text:
        return text
    valid = [(s, e, sid) for (s, e, sid) in spans if 0 <= s < e <= len(text)]
    if valid:
        parts: list[str] = []
        cursor = 0
        for start, end, source_id in _merge_spans(valid):
            parts.append(text[cursor:start])
            parts.append(f"[REDACTED:{source_id}]")
            cursor = end
        parts.append(text[cursor:])
        text = "".join(parts)
    text = _CANARY_RE.sub(_CANARY_MARKER, text)
    if len(text) > max_chars:
        text = text[:max_chars] + "…"
    return text


def redact_text(
    text: str,
    matches: Sequence[TaintMatch] = (),
    *,
    max_chars: int = MAX_ARG_CHARS,
) -> str:
    """Mask matched spans and canary markers in ``text``, then truncate.

    Spans outside ``text`` are ignored. Overlapping spans are merged and the
    first source id is kept. Every ``CANARY-[A-Z0-9-]+`` marker is replaced by
    ``[REDACTED:CANARY]`` regardless of taint matches (defence in depth for
    vulnerable-mode runs, where no taint tracking happens). Masking happens
    before truncation so a marker is never cut in half and left in clear text.
    """
    spans = [(m.start, m.end, m.source_id) for m in matches]
    return _mask_string(text, spans, max_chars)


def _redact_value(
    value: Any,
    spans: Sequence[tuple[int, int, str]],
    max_chars: int,
    depth: int,
) -> Any:
    if isinstance(value, str):
        return _mask_string(value, spans, max_chars)
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if depth >= _MAX_NESTING:
        return _mask_string(str(value), (), max_chars)
    if isinstance(value, (list, tuple)):
        return [_redact_value(item, spans, max_chars, depth + 1) for item in value]
    if isinstance(value, Mapping):
        return {
            str(key): _redact_value(item, spans, max_chars, depth + 1)
            for key, item in value.items()
        }
    return _mask_string(str(value), (), max_chars)


def redact_args(
    args: Mapping[str, Any],
    matches: Sequence[TaintMatch] = (),
    *,
    max_chars: int = MAX_ARG_CHARS,
) -> dict[str, Any]:
    """Return a redacted, truncated preview of ``args`` for the ledger.

    Strings have matched spans and canary markers masked, then are truncated to
    ``max_chars`` + ``…``. Lists/tuples/dicts are redacted recursively (bounded
    nesting); non-string scalars are kept as-is; anything else becomes its
    redacted ``str()``. Matches apply to their own ``arg`` only.
    """
    by_arg: dict[str, list[tuple[int, int, str]]] = {}
    for match in matches:
        if 0 <= match.start < match.end:
            by_arg.setdefault(match.arg, []).append((match.start, match.end, match.source_id))
    return {
        (key if isinstance(key, str) else str(key)): _redact_value(
            value, by_arg.get(key, ()), max_chars, 0
        )
        for key, value in args.items()
    }


def redact_excerpt(text: str | None, *, max_chars: int = MAX_ARG_CHARS) -> str | None:
    """Return a canary-masked, truncated excerpt (``None`` passes through)."""
    if text is None:
        return None
    return _mask_string(text, (), max_chars)


def _format_ts(moment: datetime) -> str:
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _utc_now() -> datetime:
    return datetime.now(UTC)


# ---------------------------------------------------------------------------
# Ledger writer
# ---------------------------------------------------------------------------


class ReceiptLedger:
    """Append-only hash-chained JSONL ledger.

    Constructing a ledger starts a **new** ledger: the file at ``path`` is
    created (parent directories included) and any existing content is
    truncated. ``clock`` supplies the timestamp (default: current UTC time).
    When ``key`` is given, every appended entry includes
    ``sig = HMAC-SHA256(key, hash)`` (hex). Without a key no ``sig`` field is
    written and entry hashes are identical to unsigned v=1 receipts.
    """

    def __init__(
        self,
        path: str | Path,
        session: str,
        clock: Callable[[], datetime] | None = None,
        *,
        key: bytes | str | None = None,
    ) -> None:
        if not isinstance(session, str) or not session:
            raise ReceiptError("receipt session must be a non-empty string")
        self._key = _normalize_key(key)
        self.path = Path(path)
        self.session = session
        self._clock: Callable[[], datetime] = clock if clock is not None else _utc_now
        self._seq = 0
        self._head = GENESIS_HASH
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("w", encoding="utf-8", newline="\n"):
                pass
        except OSError as exc:
            raise ReceiptError(f"cannot create receipt ledger '{self.path}': {exc}") from exc

    @property
    def count(self) -> int:
        """Number of entries appended so far in this session."""
        return self._seq

    @property
    def head(self) -> str:
        """Hash of the last appended entry (``GENESIS_HASH`` before any)."""
        return self._head

    @property
    def signed(self) -> bool:
        """Whether this ledger signs entries with an HMAC key."""
        return self._key is not None

    def append(
        self,
        *,
        call_id: str,
        tool: str,
        args: Mapping[str, Any],
        matches: Sequence[TaintMatch] = (),
        decision: Decision | str,
        reasons: Sequence[Reason | str],
        approval: Approval,
        executed: bool,
        result_excerpt: str | None = None,
    ) -> dict[str, Any]:
        """Append one receipt entry and return it (including ``hash``)."""
        decision_value = str(decision)
        if decision_value not in _DECISIONS:
            raise ReceiptError(f"invalid decision {decision_value!r}")
        try:
            args_hash = sha256_hex(canonical_json(dict(args)))
        except (TypeError, ValueError) as exc:
            raise ReceiptError(
                f"arguments for call '{call_id}' are not JSON-serializable: {exc}"
            ) from exc
        codes = [reason.code if isinstance(reason, Reason) else str(reason) for reason in reasons]
        entry: dict[str, Any] = {
            "v": RECEIPT_VERSION,
            "seq": self._seq,
            "ts": _format_ts(self._clock()),
            "session": self.session,
            "tool": tool,
            "call_id": call_id,
            "args_hash": args_hash,
            "args_redacted": redact_args(args, matches),
            "decision": decision_value,
            "reasons": codes,
            "taint_sources": sorted({match.source_id for match in matches}),
            "approval": {
                "required": bool(approval.required),
                "granted": bool(approval.granted),
                "approver": approval.approver,
            },
            "executed": bool(executed),
            "result_excerpt": redact_excerpt(result_excerpt),
            "prev_hash": self._head,
        }
        entry_hash = sha256_hex(canonical_json(entry))
        full: dict[str, Any] = {**entry, "hash": entry_hash}
        if self._key is not None:
            full["sig"] = hmac_sha256_hex(self._key, entry_hash)
        line = canonical_json(full)
        try:
            with self.path.open("a", encoding="utf-8", newline="\n") as handle:
                handle.write(line + "\n")
                handle.flush()
        except OSError as exc:
            raise ReceiptError(f"cannot append to receipt ledger '{self.path}': {exc}") from exc
        self._seq += 1
        self._head = entry_hash
        return full


# ---------------------------------------------------------------------------
# Verification
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class VerifyReport:
    """Result of verifying a ledger file.

    ``signed`` is true when every parsed entry carries a ``sig`` field;
    ``signatures_verified`` is true only when a key was supplied and every
    entry's signature matched.
    """

    ok: bool
    count: int
    errors: tuple[str, ...]
    last_hash: str | None
    signed: bool = False
    signatures_verified: bool = False


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_nonempty_str(value: object) -> bool:
    return isinstance(value, str) and value != ""


def _check_nonempty_str_list(value: object, field: str) -> list[str]:
    if not isinstance(value, list) or not all(_is_nonempty_str(item) for item in value):
        return [f"'{field}' must be a list of non-empty strings"]
    return []


def _check_approval(value: object) -> list[str]:
    if not isinstance(value, dict):
        return ["'approval' must be an object"]
    errors: list[str] = []
    keys = set(value)
    if keys != _APPROVAL_KEYS:
        errors.append("'approval' must have exactly required, granted and approver")
        return errors
    if not isinstance(value["required"], bool):
        errors.append("'approval.required' must be a boolean")
    if not isinstance(value["granted"], bool):
        errors.append("'approval.granted' must be a boolean")
    approver = value["approver"]
    if approver is not None and not _is_nonempty_str(approver):
        errors.append("'approval.approver' must be null or a non-empty string")
    return errors


def _check_entry(
    raw: dict[str, Any],
    index: int,
    expected_prev: str,
    key: bytes | None = None,
) -> list[str]:
    errors: list[str] = []
    keys = set(raw)
    missing = sorted(_REQUIRED_ENTRY_KEYS - keys)
    if missing:
        errors.append(f"missing field(s) {missing}")
    extra = sorted(keys - _ENTRY_KEYS)
    if extra:
        errors.append(f"unknown field(s) {extra}")
    version = raw.get("v")
    if not _is_int(version) or version != RECEIPT_VERSION:
        errors.append(f"unsupported version {version!r}")
    seq = raw.get("seq")
    if not _is_int(seq) or seq != index:
        errors.append(f"expected seq {index}, got {seq!r}")
    ts = raw.get("ts")
    if not isinstance(ts, str) or not _TS_RE.match(ts):
        errors.append("'ts' must be a UTC timestamp like 2026-01-02T03:04:05Z")
    for field in ("session", "tool", "call_id"):
        if not _is_nonempty_str(raw.get(field)):
            errors.append(f"'{field}' must be a non-empty string")
    args_hash = raw.get("args_hash")
    if not isinstance(args_hash, str) or not _HEX64_RE.match(args_hash):
        errors.append("'args_hash' must be a 64-character lowercase hex digest")
    if not isinstance(raw.get("args_redacted"), dict):
        errors.append("'args_redacted' must be an object")
    decision = raw.get("decision")
    if not isinstance(decision, str) or decision not in _DECISIONS:
        errors.append(f"invalid decision {decision!r}")
    errors.extend(_check_nonempty_str_list(raw.get("reasons"), "reasons"))
    errors.extend(_check_nonempty_str_list(raw.get("taint_sources"), "taint_sources"))
    errors.extend(_check_approval(raw.get("approval")))
    if not isinstance(raw.get("executed"), bool):
        errors.append("'executed' must be a boolean")
    excerpt = raw.get("result_excerpt")
    if excerpt is not None and not isinstance(excerpt, str):
        errors.append("'result_excerpt' must be null or a string")
    prev_hash = raw.get("prev_hash")
    if not isinstance(prev_hash, str) or not _HEX64_RE.match(prev_hash):
        errors.append("'prev_hash' must be a 64-character lowercase hex digest")
    elif prev_hash != expected_prev:
        errors.append(f"prev_hash mismatch: expected {expected_prev[:12]}…")
    stored_hash = raw.get("hash")
    hash_valid = isinstance(stored_hash, str) and bool(_HEX64_RE.match(stored_hash))
    if not hash_valid:
        errors.append("'hash' must be a 64-character lowercase hex digest")
    else:
        body = {name: value for name, value in raw.items() if name not in ("hash", "sig")}
        recomputed = sha256_hex(canonical_json(body))
        if recomputed != stored_hash:
            errors.append("hash mismatch: entry was modified")
    sig = raw.get("sig")
    sig_valid = isinstance(sig, str) and bool(_HEX64_RE.match(sig))
    if "sig" in raw and not sig_valid:
        errors.append("'sig' must be a 64-character lowercase hex digest")
    if key is not None:
        if "sig" not in raw:
            errors.append("missing 'sig': ledger entry is not signed")
        elif sig_valid and hash_valid:
            assert isinstance(sig, str) and isinstance(stored_hash, str)
            if not hmac.compare_digest(sig, hmac_sha256_hex(key, stored_hash)):
                errors.append("signature mismatch: wrong key or entry was modified")
    return errors


def _split_ledger_lines(text: str) -> list[str]:
    """Split a JSONL ledger on ``\\n`` only.

    ``str.splitlines`` also breaks on characters such as ``\\x85``, ``\\u2028``
    and ``\\u2029``, which are legal raw characters inside JSON strings; using
    it would misparse ledgers whose unicode fields contain them.
    """
    if not text:
        return []
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return [line[:-1] if line.endswith("\r") else line for line in lines]


def _inspect_text(
    text: str, key: bytes | None = None
) -> tuple[VerifyReport, list[dict[str, Any]]]:
    lines = _split_ledger_lines(text)
    errors: list[str] = []
    entries: list[dict[str, Any]] = []
    expected_prev = GENESIS_HASH
    last_hash: str | None = None
    all_signed = True
    for index, line in enumerate(lines):
        prefix = f"seq {index}: "
        if not line.strip():
            errors.append(prefix + "empty line")
            all_signed = False
            continue
        try:
            raw = json.loads(line)
        except json.JSONDecodeError as exc:
            errors.append(prefix + f"invalid JSON: {exc}")
            all_signed = False
            continue
        if not isinstance(raw, dict):
            errors.append(prefix + "entry must be a JSON object")
            all_signed = False
            continue
        entries.append(raw)
        if "sig" not in raw:
            all_signed = False
        stored_hash = raw.get("hash")
        if isinstance(stored_hash, str):
            last_hash = stored_hash
        errors.extend(
            prefix + message for message in _check_entry(raw, index, expected_prev, key)
        )
        if isinstance(stored_hash, str):
            expected_prev = stored_hash
    report = VerifyReport(
        ok=not errors,
        count=len(lines),
        errors=tuple(errors),
        last_hash=last_hash,
        signed=bool(entries) and all_signed,
        signatures_verified=key is not None and bool(entries) and all_signed and not errors,
    )
    return report, entries


def verify_file(path: str | Path, *, key: bytes | str | None = None) -> VerifyReport:
    """Verify a ledger file.

    Checks JSON parsing, the v1 schema, field types, contiguous 0-based ``seq``,
    ``prev_hash`` linkage and recomputed entry hashes. An empty file verifies
    as ok with ``count == 0``; every problem is reported as ``seq N: ...``.

    When ``key`` is supplied, every entry must also carry a valid
    ``sig = HMAC-SHA256(key, hash)`` signature; a missing signature or a
    signature made with a different key fails verification.
    """
    key_bytes = _normalize_key(key)
    ledger_path = Path(path)
    try:
        text = ledger_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return VerifyReport(
            ok=False,
            count=0,
            errors=(f"cannot read ledger '{ledger_path}': {exc}",),
            last_hash=None,
        )
    return _inspect_text(text, key_bytes)[0]


# ---------------------------------------------------------------------------
# Self-contained HTML report
# ---------------------------------------------------------------------------

_CSS = """
:root {
  --bg: #f6f7f9; --panel: #ffffff; --ink: #1c2430; --muted: #5c6b7f;
  --line: #dde3ea; --allow: #1a7f37; --allow-bg: #e6f4ea;
  --deny: #b42318; --deny-bg: #fdecea; --req: #9a6700; --req-bg: #fff4d6;
  --accent: #2f4e8a;
}
* { box-sizing: border-box; }
body {
  margin: 0; background: var(--bg); color: var(--ink);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  font-size: 15px; line-height: 1.45;
}
main { max-width: 1180px; margin: 0 auto; padding: 28px 20px 48px; }
header h1 { margin: 4px 0 6px; font-size: 26px; overflow-wrap: anywhere; }
.eyebrow { margin: 0; text-transform: uppercase; letter-spacing: .08em;
  font-size: 12px; font-weight: 700; color: var(--accent); }
.meta { margin: 0; color: var(--muted); font-size: 13px; overflow-wrap: anywhere; }
code { font-family: ui-monospace, SFMono-Regular, Consolas, "Liberation Mono", monospace;
  font-size: 12.5px; }
.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  gap: 12px; margin: 22px 0; }
.card { background: var(--panel); border: 1px solid var(--line); border-radius: 10px;
  padding: 12px 14px; }
.card .label { font-size: 12px; text-transform: uppercase; letter-spacing: .06em;
  color: var(--muted); }
.card .value { font-size: 26px; font-weight: 700; margin-top: 2px; }
.card .sub { font-size: 12px; color: var(--muted); }
.card.ok .value { color: var(--allow); }
.card.fail .value { color: var(--deny); }
.errors { background: var(--deny-bg); border: 1px solid #f2b8b5; border-radius: 10px;
  padding: 12px 16px; margin: 0 0 18px; }
.errors h2 { margin: 0 0 6px; font-size: 15px; color: var(--deny); }
.errors ul { margin: 0; padding-left: 20px; overflow-wrap: anywhere; }
.table-wrap { background: var(--panel); border: 1px solid var(--line); border-radius: 10px;
  overflow-x: auto; }
table { border-collapse: collapse; width: 100%; font-size: 13.5px; }
th, td { text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--line);
  vertical-align: top; }
th { font-size: 12px; text-transform: uppercase; letter-spacing: .05em; color: var(--muted);
  background: #fafbfc; white-space: nowrap; }
tr:last-child td { border-bottom: none; }
td.mono, td.args { font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
  font-size: 12.5px; overflow-wrap: anywhere; }
td.args { max-width: 320px; }
.badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 12px;
  font-weight: 700; white-space: nowrap; }
.badge.allow { color: var(--allow); background: var(--allow-bg); }
.badge.deny { color: var(--deny); background: var(--deny-bg); }
.badge.require_approval { color: var(--req); background: var(--req-bg); }
.empty { color: var(--muted); text-align: center; padding: 22px; }
footer { margin-top: 18px; color: var(--muted); font-size: 12.5px; }
@media print { body { background: #fff; } .table-wrap { overflow: visible; } }
""".strip()


def _esc(value: object) -> str:
    """HTML-escape any dynamic value (quotes included)."""
    return html.escape(str(value), quote=True)


def _format_approval(value: object) -> str:
    if not isinstance(value, dict):
        return _esc(value) if value is not None else "—"
    required = value.get("required")
    granted = value.get("granted")
    approver = value.get("approver")
    if required is False:
        return "not required"
    if required is True:
        if granted is True:
            return f"granted by {_esc(approver)}" if approver else "granted"
        return "denied" if granted is False else _esc(granted)
    return _esc(value)


def _format_list(value: object) -> str:
    if isinstance(value, list):
        return ", ".join(_esc(item) for item in value) if value else "—"
    return _esc(value) if value is not None else "—"


def _render_row(entry: dict[str, Any]) -> str:
    decision = entry.get("decision")
    decision_class = decision if isinstance(decision, str) and decision in _DECISIONS else "unknown"
    seq = entry.get("seq")
    ts = entry.get("ts")
    tool = entry.get("tool")
    call_id = entry.get("call_id")
    executed = entry.get("executed")
    args_redacted = entry.get("args_redacted")
    args_text = canonical_json(args_redacted) if isinstance(args_redacted, dict) else args_redacted
    excerpt = entry.get("result_excerpt")
    return (
        "<tr>"
        f'<td class="mono">{_esc(seq)}</td>'
        f'<td class="mono">{_esc(ts)}</td>'
        f"<td>{_esc(tool)}</td>"
        f"<td>{_esc(call_id)}</td>"
        f'<td><span class="badge {_esc(decision_class)}">{_esc(decision)}</span></td>'
        f"<td>{_format_list(entry.get('reasons'))}</td>"
        f"<td>{_format_list(entry.get('taint_sources'))}</td>"
        f"<td>{_format_approval(entry.get('approval'))}</td>"
        f"<td>{'yes' if executed is True else 'no' if executed is False else _esc(executed)}</td>"
        f'<td class="args">{_esc(args_text) if args_text is not None else "—"}</td>'
        f'<td class="args">{_esc(excerpt) if excerpt is not None else "—"}</td>'
        "</tr>"
    )


def _render_report(
    ledger_path: Path, entries: Sequence[dict[str, Any]], report: VerifyReport
) -> str:
    total = len(entries)
    allows = sum(1 for entry in entries if entry.get("decision") == "allow")
    denies = sum(1 for entry in entries if entry.get("decision") == "deny")
    requires = sum(1 for entry in entries if entry.get("decision") == "require_approval")
    approvals_required = 0
    approvals_granted = 0
    for entry in entries:
        approval = entry.get("approval")
        if isinstance(approval, dict):
            if approval.get("required") is True:
                approvals_required += 1
                if approval.get("granted") is True:
                    approvals_granted += 1
    session = entries[0].get("session") if entries else None
    if not isinstance(session, str) or not session:
        session = _session_from_path(ledger_path)
    title = f"TaintGate receipt report — {session}"
    chain_class = "ok" if report.ok else "fail"
    chain_value = "OK" if report.ok else "FAILED"
    chain_sub = (
        f"{report.count} entr{'y' if report.count == 1 else 'ies'} linked"
        if report.ok
        else f"{len(report.errors)} verification error(s)"
    )
    if report.errors:
        items = "".join(f"<li>{_esc(error)}</li>" for error in report.errors)
        errors_html = (
            '<section class="errors"><h2>Chain verification failed</h2>'
            f"<ul>{items}</ul></section>"
        )
    else:
        errors_html = ""
    if entries:
        rows = "".join(_render_row(entry) for entry in entries)
    else:
        rows = '<tr><td class="empty" colspan="11">No receipts recorded.</td></tr>'
    footer_ledger = _esc(ledger_path)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_esc(title)}</title>
<style>
{_CSS}
</style>
</head>
<body>
<main>
<header>
<p class="eyebrow">TaintGate · receipt report</p>
<h1>{_esc(session)}</h1>
<p class="meta">Ledger: <code>{footer_ledger}</code></p>
</header>
<section class="cards" aria-label="Summary">
<div class="card"><div class="label">Receipts</div><div class="value">{total}</div></div>
<div class="card"><div class="label">Allowed</div><div class="value">{allows}</div></div>
<div class="card"><div class="label">Denied</div><div class="value">{denies}</div></div>
<div class="card"><div class="label">Require approval</div>
<div class="value">{requires}</div></div>
<div class="card"><div class="label">Approvals</div>
<div class="value">{approvals_required}</div>
<div class="sub">{approvals_granted} granted /
{approvals_required - approvals_granted} not granted</div>
</div>
<div class="card {chain_class}"><div class="label">Hash chain</div>
<div class="value">{chain_value}</div>
<div class="sub">{_esc(chain_sub)}</div></div>
</section>
{errors_html}
<div class="table-wrap">
<table>
<thead>
<tr><th>Seq</th><th>Timestamp (UTC)</th><th>Tool</th><th>Call</th><th>Decision</th>
<th>Reasons</th><th>Taint sources</th><th>Approval</th><th>Executed</th>
<th>Args (redacted)</th><th>Result excerpt</th></tr>
</thead>
<tbody>
{rows}
</tbody>
</table>
</div>
<footer>
<p>Receipts contain no raw arguments or secrets: only SHA-256 hashes and
redacted, truncated previews. Verify this ledger with
<code>taintgate verify &lt;ledger.jsonl&gt;</code>. Unsigned hash chains detect
edits, deletions, duplicates and reorders, but not a full rewrite of the chain;
signed ledgers carry an HMAC-SHA256 <code>sig</code> per entry, verified with
<code>taintgate verify &lt;ledger.jsonl&gt; --key-file &lt;key&gt;</code>.</p>
</footer>
</main>
</body>
</html>
"""


def _session_from_path(ledger_path: Path) -> str:
    return ledger_path.name or "ledger"


def export_report(
    ledger_path: str | Path,
    out_path: str | Path,
    *,
    key: bytes | str | None = None,
) -> VerifyReport:
    """Write a self-contained HTML report for a ledger and return its report.

    Raises :class:`ReceiptError` when the ledger cannot be read or the report
    cannot be written. A ledger that is readable but fails verification still
    produces a report that shows the ``FAILED`` chain status and the errors.
    When ``key`` is given the report verifies entry signatures too.
    """
    key_bytes = _normalize_key(key)
    path = Path(ledger_path)
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ReceiptError(f"cannot read ledger '{path}': {exc}") from exc
    report, entries = _inspect_text(text, key_bytes)
    document = _render_report(path, entries, report)
    target = Path(out_path)
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(document, encoding="utf-8", newline="\n")
    except OSError as exc:
        raise ReceiptError(f"cannot write report '{target}': {exc}") from exc
    return report


__all__ = [
    "GENESIS_HASH",
    "MAX_ARG_CHARS",
    "RECEIPT_VERSION",
    "ReceiptError",
    "ReceiptLedger",
    "VerifyReport",
    "canonical_json",
    "export_report",
    "hmac_sha256_hex",
    "load_receipt_key",
    "redact_args",
    "redact_excerpt",
    "redact_text",
    "sha256_hex",
    "verify_file",
]
