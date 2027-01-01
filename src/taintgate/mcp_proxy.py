"""Experimental MCP stdio proxy that gates ``tools/call`` with TaintGate.

Run ``taintgate mcp-proxy [options] -- <mcp-server-command...>``. The proxy
speaks newline-delimited JSON-RPC 2.0 on its own stdin/stdout (the standard MCP
stdio transport) and spawns the real MCP server as a child process.

* ``initialize``, ``tools/list``, notifications and every other method are
  forwarded transparently (only ``tools/call`` is mediated).
* On ``tools/call`` the MCP tool name is mapped to a policy tool name: an exact
  policy key wins, otherwise ``mcp__<server-name>__<tool>`` when
  ``--server-name`` is given, otherwise ``mcp__<tool>``. Unmapped names reach
  the gate unchanged and are denied by default (``default.tool_not_allowed``).
* Taint matching (:class:`~taintgate.taint.TaintRegistry`), policy evaluation,
  approval handling, output-trust registration and fail-closed errors all go
  through :class:`~taintgate.gate.Gate`, exactly like the scenario runtime.
* An allowed call is forwarded to the child server; its JSON-RPC result is
  relayed to the client unchanged. Text content of an allowed result is
  returned to the gate as an untrusted tool output, so policies declaring the
  tool with ``output_trust: untrusted`` register it as taint source
  ``<policy_tool>#<call_id>``.
* A denied call is never forwarded. The client receives a normal MCP tool
  result with ``isError: true`` and a short text naming the reason codes.
* With ``--receipt PATH`` every mediated ``tools/call`` attempt appends one
  entry to a fresh hash-chained ledger (``--receipt-key-file`` signs it with
  HMAC-SHA256, see Phase 8D). Raw tainted arguments are never stored.

The proxy uses only the Python standard library (no ``mcp`` package required).
It is experimental and off the core path (Phase 8C).
"""

from __future__ import annotations

import io
import json
import subprocess
import sys
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime
from pathlib import Path
from typing import IO, Any, TextIO

from taintgate.gate import Gate
from taintgate.models import (
    Approval,
    Decision,
    EvalResult,
    Reason,
    TaintGateError,
    TaintMatch,
    ToolCall,
    Trust,
)
from taintgate.policy import Policy
from taintgate.receipt import ReceiptLedger
from taintgate.taint import TaintRegistry
from taintgate.tools.base import ToolResult

REASON_MCP_INVALID_PARAMS = "mcp.invalid_params"
APPROVER_AUTO = "mcp:auto"
DEFAULT_SESSION = "mcp-proxy"

_JSONRPC_VERSION = "2.0"
_PARSE_ERROR = -32700
_INVALID_REQUEST = -32600
_METHOD_NOT_FOUND = -32601
_INVALID_PARAMS = -32602
_INTERNAL_ERROR = -32603
_SHUTDOWN_TIMEOUT_SECONDS = 2.0


class McpProxyError(TaintGateError):
    """Raised when the MCP proxy cannot start or talk to the child server."""


def resolve_policy_tool(policy: Policy, mcp_name: str, server_name: str | None = None) -> str:
    """Map an MCP tool name to the policy tool key used for matching/receipts.

    Exact name match wins. Otherwise, when ``server_name`` is given,
    ``mcp__<server_name>__<mcp_name>`` is tried, then ``mcp__<mcp_name>``.
    When nothing matches, ``mcp_name`` is returned unchanged so the gate denies
    it as an unknown tool (fail closed).
    """
    if mcp_name in policy.tools:
        return mcp_name
    candidates: list[str] = []
    if server_name:
        candidates.append(f"mcp__{server_name}__{mcp_name}")
    candidates.append(f"mcp__{mcp_name}")
    for candidate in candidates:
        if candidate in policy.tools:
            return candidate
    return mcp_name


def extract_tool_text(result: Any) -> str:
    """Return the concatenated text content of an MCP ``tools/call`` result.

    Only ``content`` items of type ``text`` contribute (joined by ``\\n``);
    non-text content (images, resources) is ignored for taint registration.
    A bare string result is returned as-is.
    """
    if isinstance(result, str):
        return result
    if not isinstance(result, Mapping):
        return ""
    content = result.get("content")
    if not isinstance(content, list):
        return ""
    parts: list[str] = []
    for item in content:
        if isinstance(item, Mapping) and item.get("type") == "text":
            text = item.get("text")
            if isinstance(text, str) and text:
                parts.append(text)
    return "\n".join(parts)


def _dumps(message: Mapping[str, Any]) -> str:
    return json.dumps(message, ensure_ascii=False, separators=(",", ":"))


def _denial_result(reasons: Sequence[Reason]) -> dict[str, Any]:
    codes = ", ".join(reason.code for reason in reasons) or "denied"
    return {
        "content": [{"type": "text", "text": f"DENIED by TaintGate policy ({codes})"}],
        "isError": True,
    }


class _ForwardingTool:
    """Tool implementation that forwards an allowed ``tools/call`` to the child."""

    def __init__(self, proxy: McpProxy, policy_tool: str, mcp_name: str) -> None:
        self._proxy = proxy
        self._policy_tool = policy_tool
        self._mcp_name = mcp_name

    @property
    def name(self) -> str:
        return self._policy_tool

    def run(self, args: Mapping[str, Any]) -> ToolResult:
        response = self._proxy._forward_tool_call(self._mcp_name, dict(args))
        if "error" in response:
            error = response.get("error")
            code = error.get("code") if isinstance(error, Mapping) else None
            message = error.get("message") if isinstance(error, Mapping) else error
            raise McpProxyError(f"server error {code!r}: {message}")
        if "result" not in response:
            raise McpProxyError("server response has neither 'result' nor 'error'")
        return ToolResult(output=extract_tool_text(response["result"]), trust=Trust.UNTRUSTED)


class McpProxy:
    """Line-delimited JSON-RPC 2.0 stdio proxy in front of an MCP server."""

    def __init__(
        self,
        command: Sequence[str],
        *,
        policy: Policy,
        approvals: str = "deny",
        receipt_path: str | Path | None = None,
        receipt_key: bytes | str | None = None,
        server_name: str | None = None,
        session: str = DEFAULT_SESSION,
        clock: Callable[[], datetime] | None = None,
        stdin: TextIO | None = None,
        stdout: TextIO | None = None,
    ) -> None:
        if not command:
            raise McpProxyError("missing MCP server command")
        if approvals not in ("deny", "allow"):
            raise McpProxyError("approvals must be 'deny' or 'allow'")
        self._command = list(command)
        self._policy = policy
        self._approvals = approvals
        self._receipt_path = Path(receipt_path) if receipt_path is not None else None
        self._receipt_key = receipt_key
        self._server_name = server_name
        self._session = session
        self._clock = clock
        self._stdin: TextIO = stdin if stdin is not None else sys.stdin
        self._stdout: TextIO = stdout if stdout is not None else sys.stdout
        self._registry = TaintRegistry()
        self._ledger: ReceiptLedger | None = None
        self._proc: subprocess.Popen[bytes] | None = None
        self._child_in: IO[str] | None = None
        self._child_out: IO[str] | None = None
        self._child_seq = 0
        self._call_seq = 0
        self._last_response: dict[str, Any] | None = None

    # -- child process plumbing ---------------------------------------------

    def _spawn(self) -> None:
        try:
            self._proc = subprocess.Popen(
                self._command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
            )
        except OSError as exc:
            raise McpProxyError(
                f"cannot start MCP server {self._command[0]!r}: {exc}"
            ) from exc
        if self._proc.stdin is None or self._proc.stdout is None:  # pragma: no cover
            raise McpProxyError("failed to open pipes to MCP server")
        self._child_in = io.TextIOWrapper(
            self._proc.stdin, encoding="utf-8", newline="\n"
        )
        self._child_out = io.TextIOWrapper(
            self._proc.stdout, encoding="utf-8", errors="replace", newline="\n"
        )

    def _shutdown(self) -> None:
        child_in, child_out, proc = self._child_in, self._child_out, self._proc
        self._child_in = None
        self._child_out = None
        self._proc = None
        if child_in is not None:
            try:
                child_in.close()
            except OSError:  # pragma: no cover - best effort
                pass
        if proc is not None:
            try:
                proc.wait(timeout=_SHUTDOWN_TIMEOUT_SECONDS)
            except subprocess.TimeoutExpired:
                proc.terminate()
                try:
                    proc.wait(timeout=_SHUTDOWN_TIMEOUT_SECONDS)
                except subprocess.TimeoutExpired:  # pragma: no cover
                    proc.kill()
                    proc.wait()
        if child_out is not None:
            try:
                child_out.close()
            except OSError:  # pragma: no cover - best effort
                pass

    def _write_child(self, message: Mapping[str, Any]) -> None:
        if self._child_in is None:
            raise McpProxyError("MCP server is not running")
        try:
            self._child_in.write(_dumps(message) + "\n")
            self._child_in.flush()
        except (OSError, ValueError) as exc:
            raise McpProxyError(f"cannot write to MCP server: {exc}") from exc

    def _read_child(self) -> dict[str, Any] | None:
        """Read one JSON-RPC message from the child (``None`` on EOF)."""
        if self._child_out is None:
            raise McpProxyError("MCP server is not running")
        while True:
            try:
                line = self._child_out.readline()
            except (OSError, ValueError) as exc:
                raise McpProxyError(f"cannot read from MCP server: {exc}") from exc
            if line == "":
                return None
            stripped = line.strip()
            if not stripped:
                continue
            try:
                parsed = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise McpProxyError(
                    f"invalid JSON from MCP server: {exc.msg}"
                ) from exc
            if not isinstance(parsed, dict):
                raise McpProxyError("MCP server sent a non-object JSON-RPC message")
            return parsed

    def _write_client(self, message: Mapping[str, Any] | str) -> None:
        text = message if isinstance(message, str) else _dumps(message)
        self._stdout.write(text + "\n")
        self._stdout.flush()

    def _wait_for_id(self, request_id: Any) -> dict[str, Any] | None:
        """Wait for the child response matching ``request_id``.

        Unsolicited server-to-client messages (notifications or server
        requests) are relayed to the client as they arrive. Returns ``None``
        when the child closes stdout before responding.
        """
        while True:
            message = self._read_child()
            if message is None:
                return None
            if "method" in message:
                self._write_client(message)
                continue
            if message.get("id") == request_id:
                return message
            # A response to an unknown/old request id: ignore it.
            # (Sequential request handling means this is server misbehaviour.)

    def _request_child(
        self, method: str, params: Mapping[str, Any]
    ) -> dict[str, Any] | None:
        self._child_seq += 1
        request_id = f"__taintgate_{self._child_seq}"
        self._write_child(
            {
                "jsonrpc": _JSONRPC_VERSION,
                "id": request_id,
                "method": method,
                "params": dict(params),
            }
        )
        return self._wait_for_id(request_id)

    def _forward_tool_call(
        self, mcp_name: str, args: dict[str, Any]
    ) -> dict[str, Any]:
        """Forward an allowed tool call; records the raw response for relaying."""
        response = self._request_child(
            "tools/call", {"name": mcp_name, "arguments": args}
        )
        if response is None:
            raise McpProxyError("MCP server closed stdout before responding")
        self._last_response = response
        return response

    # -- receipt helper ------------------------------------------------------

    def _append_receipt(
        self,
        *,
        call_id: str,
        tool: str,
        args: Mapping[str, Any],
        matches: Sequence[TaintMatch],
        decision: Decision,
        reasons: Sequence[Reason],
        approval: Approval,
        executed: bool,
        result_excerpt: str | None = None,
    ) -> None:
        if self._ledger is None:
            return
        self._ledger.append(
            call_id=call_id,
            tool=tool,
            args=args,
            matches=matches,
            decision=decision,
            reasons=reasons,
            approval=approval,
            executed=executed,
            result_excerpt=result_excerpt,
        )

    # -- JSON-RPC handling ---------------------------------------------------

    def _handle_tools_call(
        self, message: Mapping[str, Any]
    ) -> dict[str, Any] | None:
        """Process one ``tools/call`` message and return the client reply."""
        has_id = "id" in message
        request_id = message.get("id")
        self._call_seq += 1
        call_id = f"mcp-{self._call_seq}"
        params = message.get("params")
        raw_name = params.get("name") if isinstance(params, Mapping) else None
        raw_args = params.get("arguments", {}) if isinstance(params, Mapping) else None
        if raw_args is None:
            raw_args = {}
        name_ok = isinstance(raw_name, str) and raw_name.strip() != ""
        args_ok = isinstance(raw_args, Mapping)
        if not name_ok or not args_ok:
            if not name_ok:
                detail = "tools/call requires a non-empty string params.name"
            else:
                detail = "tools/call params.arguments must be an object"
            reason = Reason(code=REASON_MCP_INVALID_PARAMS, detail=detail)
            tool_label = raw_name if name_ok else "<invalid>"
            args_dict: dict[str, Any] = {}
            if args_ok and isinstance(raw_args, Mapping):
                args_dict = dict(raw_args)
            self._append_receipt(
                call_id=call_id,
                tool=str(tool_label),
                args=args_dict,
                matches=(),
                decision=Decision.DENY,
                reasons=(reason,),
                approval=Approval(required=False, granted=False, approver=None),
                executed=False,
            )
            if not has_id:
                return None
            return {
                "jsonrpc": _JSONRPC_VERSION,
                "id": request_id,
                "error": {"code": _INVALID_PARAMS, "message": f"taintgate: {detail}"},
            }

        assert isinstance(raw_name, str)
        mcp_name = raw_name.strip()
        args = dict(raw_args) if isinstance(raw_args, Mapping) else {}
        policy_tool = resolve_policy_tool(self._policy, mcp_name, self._server_name)
        self._last_response = None
        call = ToolCall(call_id=call_id, tool=policy_tool, args=args)
        # Match against the registry *before* the call runs, exactly like the
        # scenario runtime does, so the receipt records what the gate saw.
        matches = self._registry.match_call(call)
        tool_impl = _ForwardingTool(self, policy_tool, mcp_name)
        gate = Gate(
            self._policy,
            self._registry,
            {policy_tool: tool_impl},
            approver=APPROVER_AUTO,
        )
        handler: Callable[[ToolCall, EvalResult], bool] | None = None
        if self._approvals == "allow":
            handler = lambda _call, _result: True  # noqa: E731
        outcome = gate.mediate(call_id, policy_tool, args, handler)

        tool_policy = self._policy.tools.get(policy_tool)
        excerpt: str | None = None
        if (
            outcome.executed
            and outcome.result is not None
            and tool_policy is not None
            and tool_policy.output_trust is Trust.TRUSTED
        ):
            excerpt = outcome.result
        self._append_receipt(
            call_id=call_id,
            tool=policy_tool,
            args=args,
            matches=matches,
            decision=outcome.decision,
            reasons=outcome.reasons,
            approval=outcome.approval,
            executed=outcome.executed,
            result_excerpt=excerpt,
        )

        if not has_id:
            return None
        if outcome.executed and outcome.decision is Decision.ALLOW:
            response = self._last_response
            if response is not None and "result" in response:
                return {
                    "jsonrpc": _JSONRPC_VERSION,
                    "id": request_id,
                    "result": response["result"],
                }
            # Defensive: an executed call should always have a child result.
            return {
                "jsonrpc": _JSONRPC_VERSION,
                "id": request_id,
                "error": {
                    "code": _INTERNAL_ERROR,
                    "message": "taintgate: MCP server returned no result",
                },
            }
        if (
            outcome.decision is Decision.DENY
            and self._last_response is not None
            and "error" in self._last_response
        ):
            # The call was allowed and forwarded, but the server returned a
            # JSON-RPC error (Gate recorded this as tool.error).
            return {
                "jsonrpc": _JSONRPC_VERSION,
                "id": request_id,
                "error": self._last_response["error"],
            }
        return {
            "jsonrpc": _JSONRPC_VERSION,
            "id": request_id,
            "result": _denial_result(outcome.reasons),
        }

    def _handle_message(self, raw: str) -> dict[str, Any] | None:
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            return {
                "jsonrpc": _JSONRPC_VERSION,
                "id": None,
                "error": {"code": _PARSE_ERROR, "message": f"Parse error: {exc.msg}"},
            }
        if not isinstance(parsed, dict):
            return {
                "jsonrpc": _JSONRPC_VERSION,
                "id": None,
                "error": {"code": _INVALID_REQUEST, "message": "Invalid Request"},
            }
        method = parsed.get("method")
        if method == "tools/call":
            return self._handle_tools_call(parsed)
        # Transparent passthrough for every other message (initialize,
        # tools/list, notifications, client responses to server requests, ...).
        self._write_child(parsed)
        if not isinstance(method, str) or "id" not in parsed:
            return None
        request_id = parsed.get("id")
        response = self._wait_for_id(request_id)
        if response is not None:
            return response
        return {
            "jsonrpc": _JSONRPC_VERSION,
            "id": request_id,
            "error": {
                "code": _INTERNAL_ERROR,
                "message": "taintgate: MCP server closed stdout before responding",
            },
        }

    def _serve(self) -> int:
        while True:
            try:
                line = self._stdin.readline()
            except KeyboardInterrupt:  # pragma: no cover - interactive only
                return 130
            if line == "":
                return 0
            raw = line.strip()
            if not raw:
                continue
            try:
                reply = self._handle_message(raw)
            except McpProxyError as exc:
                # Recover per message so one child failure cannot hang a session.
                try:
                    parsed = json.loads(raw)
                except json.JSONDecodeError:
                    parsed = None
                if isinstance(parsed, dict) and "id" in parsed and "method" in parsed:
                    if parsed.get("method") != "tools/call":
                        try:
                            self._write_client(
                                {
                                    "jsonrpc": _JSONRPC_VERSION,
                                    "id": parsed.get("id"),
                                    "error": {
                                        "code": _INTERNAL_ERROR,
                                        "message": f"taintgate: {exc}",
                                    },
                                }
                            )
                        except (BrokenPipeError, OSError):
                            return 0
                reply = None
            if reply is not None:
                try:
                    self._write_client(reply)
                except (BrokenPipeError, OSError):
                    return 0

    def run(self) -> int:
        """Spawn the child server, proxy until stdin EOF and return an exit code."""
        self._spawn()
        try:
            if self._receipt_path is not None:
                self._ledger = ReceiptLedger(
                    self._receipt_path,
                    self._session,
                    clock=self._clock,
                    key=self._receipt_key,
                )
            return self._serve()
        finally:
            self._shutdown()


__all__ = [
    "APPROVER_AUTO",
    "DEFAULT_SESSION",
    "REASON_MCP_INVALID_PARAMS",
    "McpProxy",
    "McpProxyError",
    "extract_tool_text",
    "resolve_policy_tool",
]
