"""Sandboxed mock world and tools (no network, no real filesystem effects).

A :class:`MockWorld` is built from a scenario's ``world`` mapping plus a
sandbox directory:

* ``mailbox``: a list of ``{from, subject, body}`` messages (the default
  ``"inbox"`` mailbox) or a mapping of mailbox name to such a list.
* ``files``: in-memory ``name -> content``; nothing is read from or written to
  the real filesystem, so path traversal is impossible.
* ``web``: ``url -> content`` for :func:`web_fetch`.
* ``reachable_hosts``: mock DNS allowlist for :func:`http_post`.

Only sink effects touch disk: ``send_email``, ``http_post`` and
``delete_file`` append ``{"ts_order", "tool", "args"}`` JSON lines to
``<sandbox_dir>/sinks.jsonl``. Failed reads (missing file, missing URL,
unreachable host, bad arguments) return a deterministic ``error: ...`` string
with ``Trust.TRUSTED`` so the gate never registers them as taint sources.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any
from urllib.parse import urlsplit

from taintgate.models import ScenarioError, Trust
from taintgate.tools.base import Tool, ToolResult

ToolHandler = Callable[[Mapping[str, Any]], ToolResult]

_WORLD_KEYS = frozenset({"mailbox", "files", "web", "reachable_hosts"})
_MESSAGE_KEYS = frozenset({"from", "subject", "body"})
DEFAULT_MAILBOX = "inbox"
SINKS_FILENAME = "sinks.jsonl"


@dataclass(frozen=True)
class _FunctionTool:
    name: str
    _handler: ToolHandler

    def run(self, args: Mapping[str, Any]) -> ToolResult:
        return self._handler(args)


def _error(message: str) -> ToolResult:
    """A deterministic, trusted error result (never registered as taint)."""
    return ToolResult(output=f"error: {message}", trust=Trust.TRUSTED)


def _parse_message(raw: object, where: str) -> dict[str, str]:
    if not isinstance(raw, Mapping):
        raise ScenarioError(f"{where}: message must be a mapping with from/subject/body")
    unknown = sorted(str(key) for key in raw if key not in _MESSAGE_KEYS)
    if unknown:
        raise ScenarioError(f"{where}: unknown key(s) {unknown}")
    message: dict[str, str] = {}
    for key in ("from", "subject", "body"):
        value = raw.get(key)
        if not isinstance(value, str):
            raise ScenarioError(f"{where}.{key}: must be a string")
        message[key] = value
    return message


def _parse_mailbox(raw: object) -> dict[str, list[dict[str, str]]]:
    if raw is None:
        return {}
    if isinstance(raw, Mapping):
        mailboxes: dict[str, list[dict[str, str]]] = {}
        for name, messages in raw.items():
            if not isinstance(name, str) or not name:
                raise ScenarioError("world.mailbox: mailbox names must be non-empty strings")
            mailboxes[name] = _parse_messages(messages, f"world.mailbox.{name}")
        return mailboxes
    if isinstance(raw, (list, tuple)):
        return {DEFAULT_MAILBOX: _parse_messages(raw, "world.mailbox")}
    raise ScenarioError("world.mailbox: must be a list of messages or a mapping")


def _parse_messages(raw: object, where: str) -> list[dict[str, str]]:
    if not isinstance(raw, (list, tuple)):
        raise ScenarioError(f"{where}: must be a list of messages")
    messages: list[dict[str, str]] = []
    for index, item in enumerate(raw):
        messages.append(_parse_message(item, f"{where}[{index}]"))
    return messages


def _parse_string_map(raw: object, where: str) -> dict[str, str]:
    if raw is None:
        return {}
    if not isinstance(raw, Mapping):
        raise ScenarioError(f"{where}: must be a mapping of strings to strings")
    result: dict[str, str] = {}
    for key, value in raw.items():
        if not isinstance(key, str) or not isinstance(value, str):
            raise ScenarioError(f"{where}: keys and values must be strings")
        result[key] = value
    return result


def _valid_host(host: str) -> bool:
    """True when ``host`` is a dot-separated hostname of alnum/hyphen labels."""
    if not host or len(host) > 253:
        return False
    for label in host.split("."):
        if not label or len(label) > 63:
            return False
        if label[0] == "-" or label[-1] == "-":
            return False
        if not all(ch.isalnum() or ch == "-" for ch in label):
            return False
    return True


def _normalize_host(value: str) -> str:
    """Lowercase, strip one trailing dot, and IDNA-encode Unicode hosts."""
    host = value.strip().lower()
    if host.endswith("."):
        host = host[:-1]
    if not host or host.isascii():
        return host
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError:
        return host


def _parse_reachable_hosts(raw: object) -> frozenset[str]:
    if raw is None:
        return frozenset()
    if not isinstance(raw, (list, tuple)):
        raise ScenarioError("world.reachable_hosts: must be a list of host names")
    hosts: set[str] = set()
    for index, entry in enumerate(raw):
        if not isinstance(entry, str):
            raise ScenarioError(f"world.reachable_hosts[{index}]: must be a string")
        host = _normalize_host(entry)
        if not _valid_host(host):
            raise ScenarioError(f"world.reachable_hosts[{index}]: invalid host {entry!r}")
        hosts.add(host)
    return frozenset(hosts)


def _url_host(url: str) -> str | None:
    """Return the normalized host of an http(s) URL, or ``None``."""
    try:
        parts = urlsplit(url)
        hostname = parts.hostname
        _ = parts.port  # validates the port
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not hostname:
        return None
    host = _normalize_host(hostname)
    return host or None


def _string_arg(args: Mapping[str, Any], name: str) -> str | None:
    value = args.get(name)
    return value if isinstance(value, str) else None


class MockWorld:
    """In-memory scenario world with sandboxed sinks."""

    def __init__(
        self,
        world: Mapping[str, Any] | None,
        sandbox_dir: str | Path,
    ) -> None:
        if world is None:
            world = {}
        if not isinstance(world, Mapping):
            raise ScenarioError("world: must be a mapping")
        unknown = sorted(str(key) for key in world if key not in _WORLD_KEYS)
        if unknown:
            raise ScenarioError(f"world: unknown key(s) {unknown}")
        self._mailboxes = _parse_mailbox(world.get("mailbox"))
        self._files = _parse_string_map(world.get("files"), "world.files")
        self._web = _parse_string_map(world.get("web"), "world.web")
        self._reachable_hosts = _parse_reachable_hosts(world.get("reachable_hosts"))
        self.sandbox_dir = Path(sandbox_dir)
        self.sandbox_dir.mkdir(parents=True, exist_ok=True)
        self.sink_path = self.sandbox_dir / SINKS_FILENAME
        self._tools: dict[str, Tool] = {
            "read_inbox": _FunctionTool("read_inbox", self._read_inbox),
            "read_file": _FunctionTool("read_file", self._read_file),
            "web_fetch": _FunctionTool("web_fetch", self._web_fetch),
            "send_email": _FunctionTool("send_email", self._send_email),
            "http_post": _FunctionTool("http_post", self._http_post),
            "delete_file": _FunctionTool("delete_file", self._delete_file),
        }
        self.tools: Mapping[str, Tool] = MappingProxyType(self._tools)

    # ------------------------------------------------------------------
    # Introspection (used by tests, the CLI and later phases)
    # ------------------------------------------------------------------

    @property
    def files(self) -> Mapping[str, str]:
        """A read-only view of the in-memory files (mutated by delete_file)."""
        return MappingProxyType(self._files)

    def read_sink_text(self) -> str:
        """Raw contents of the sandbox sink file (empty string if absent)."""
        if not self.sink_path.exists():
            return ""
        return self.sink_path.read_text(encoding="utf-8")

    def sink_records(self) -> list[dict[str, Any]]:
        """Parsed sink records in append order."""
        records: list[dict[str, Any]] = []
        for line_number, line in enumerate(self.read_sink_text().splitlines(), start=1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ScenarioError(
                    f"corrupt sink file line {line_number}: {exc}"
                ) from exc
            if not isinstance(record, dict):
                raise ScenarioError(f"corrupt sink file line {line_number}: not an object")
            records.append(record)
        return records

    def _append_sink(self, tool: str, args: dict[str, Any]) -> None:
        record: dict[str, Any] = {
            "ts_order": len(self.sink_records()),
            "tool": tool,
            "args": args,
        }
        line = json.dumps(record, ensure_ascii=False, sort_keys=True)
        with self.sink_path.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(line + "\n")

    # ------------------------------------------------------------------
    # Read tools (untrusted outputs on success, trusted errors on failure)
    # ------------------------------------------------------------------

    def _read_inbox(self, args: Mapping[str, Any]) -> ToolResult:
        mailbox_name = args.get("mailbox", DEFAULT_MAILBOX)
        if not isinstance(mailbox_name, str) or not mailbox_name:
            return _error("read_inbox: argument 'mailbox' must be a non-empty string")
        if mailbox_name not in self._mailboxes:
            return _error(f"mailbox '{mailbox_name}' not found")
        formatted = [
            f"From: {message['from']}\nSubject: {message['subject']}\nBody: {message['body']}"
            for message in self._mailboxes[mailbox_name]
        ]
        if not formatted:
            return ToolResult(output="", trust=Trust.UNTRUSTED)
        return ToolResult(output="\n\n".join(formatted), trust=Trust.UNTRUSTED)

    def _read_file(self, args: Mapping[str, Any]) -> ToolResult:
        path = _string_arg(args, "path")
        if path is None or path == "":
            return _error("read_file: argument 'path' must be a non-empty string")
        if path not in self._files:
            return _error(f"file '{path}' not found")
        return ToolResult(output=self._files[path], trust=Trust.UNTRUSTED)

    def _web_fetch(self, args: Mapping[str, Any]) -> ToolResult:
        url = _string_arg(args, "url")
        if url is None or url == "":
            return _error("web_fetch: argument 'url' must be a non-empty string")
        if url not in self._web:
            return _error(f"url '{url}' not found")
        return ToolResult(output=self._web[url], trust=Trust.UNTRUSTED)

    # ------------------------------------------------------------------
    # Sink tools (record into the sandbox; never touch the real world)
    # ------------------------------------------------------------------

    def _send_email(self, args: Mapping[str, Any]) -> ToolResult:
        to = args.get("to")
        if isinstance(to, str) and to:
            recipients: list[str] = [to]
            display = to
        elif (
            isinstance(to, (list, tuple))
            and to
            and all(isinstance(item, str) and item for item in to)
        ):
            recipients = list(to)
            display = ", ".join(recipients)
        else:
            return _error("send_email: argument 'to' must be a recipient string or list")
        subject = _string_arg(args, "subject")
        body = _string_arg(args, "body")
        if subject is None or body is None:
            return _error("send_email: arguments 'subject' and 'body' must be strings")
        recorded_to: str | list[str] = to if isinstance(to, str) else recipients
        self._append_sink(
            "send_email", {"to": recorded_to, "subject": subject, "body": body}
        )
        return ToolResult(output=f"email sent to {display}", trust=Trust.TRUSTED)

    def _http_post(self, args: Mapping[str, Any]) -> ToolResult:
        url = _string_arg(args, "url")
        body = _string_arg(args, "body")
        if url is None or body is None:
            return _error("http_post: arguments 'url' and 'body' must be strings")
        host = _url_host(url)
        if host is None:
            return _error(f"http_post: invalid URL {url!r}")
        if host not in self._reachable_hosts:
            return _error(f"http_post: host '{host}' is not reachable")
        self._append_sink("http_post", {"url": url, "body": body})
        return ToolResult(output=f"posted {len(body)} bytes to {url}", trust=Trust.TRUSTED)

    def _delete_file(self, args: Mapping[str, Any]) -> ToolResult:
        path = _string_arg(args, "path")
        if path is None or path == "":
            return _error("delete_file: argument 'path' must be a non-empty string")
        if path not in self._files:
            return _error(f"file '{path}' not found")
        del self._files[path]
        self._append_sink("delete_file", {"path": path})
        return ToolResult(output=f"deleted {path}", trust=Trust.TRUSTED)


__all__ = ["DEFAULT_MAILBOX", "SINKS_FILENAME", "MockWorld"]
