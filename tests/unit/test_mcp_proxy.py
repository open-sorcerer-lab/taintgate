"""Unit tests for the experimental MCP stdio proxy helpers (Phase 8C)."""

from __future__ import annotations

import io
import json
import subprocess
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest

from taintgate.mcp_proxy import (
    McpProxy,
    McpProxyError,
    _ForwardingTool,
    extract_tool_text,
    resolve_policy_tool,
)
from taintgate.models import Trust
from taintgate.policy import load_bundled_policy, load_policy
from taintgate.tools.base import ToolResult

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
MCP_POLICY = FIXTURES / "mcp_policy.yaml"
ALIAS_POLICY = FIXTURES / "mcp_alias_policy.yaml"


def test_extract_tool_text_handles_mcp_content_variants() -> None:
    result = {
        "content": [
            {"type": "text", "text": "first line"},
            {"type": "image", "data": "AAAA", "mimeType": "image/png"},
            {"type": "text", "text": ""},
            {"type": "text", "text": 123},
            {"type": "text", "text": "second line"},
            "not-a-mapping",
        ],
        "isError": False,
    }
    assert extract_tool_text(result) == "first line\nsecond line"
    assert extract_tool_text("bare string") == "bare string"
    assert extract_tool_text({"content": []}) == ""
    assert extract_tool_text({"content": "nope"}) == ""
    assert extract_tool_text({"no": "content"}) == ""
    assert extract_tool_text(None) == ""
    assert extract_tool_text(42) == ""


def test_resolve_policy_tool_exact_alias_fallback_and_unknown() -> None:
    mcp_policy = load_policy(MCP_POLICY)
    assert resolve_policy_tool(mcp_policy, "read_note", "notes") == "read_note"
    assert resolve_policy_tool(mcp_policy, "unknown", "notes") == "unknown"

    alias_policy = load_policy(ALIAS_POLICY)
    # Without the server name there is no mapping: fail closed via unknown tool.
    assert resolve_policy_tool(alias_policy, "read_note") == "read_note"
    assert (
        resolve_policy_tool(alias_policy, "read_note", "notes") == "mcp__notes__read_note"
    )
    # mcp__<tool> fallback when no server name is given.
    assert resolve_policy_tool(alias_policy, "notes__read_note") == "mcp__notes__read_note"
    # "mcp__<tool>" is also tried for an exact-looking tool name.
    assert (
        resolve_policy_tool(load_bundled_policy(), "read_file", "filesystem") == "read_file"
    )


def test_proxy_constructor_validation() -> None:
    policy = load_policy(MCP_POLICY)
    with pytest.raises(McpProxyError, match="missing MCP server command"):
        McpProxy([], policy=policy)
    with pytest.raises(McpProxyError, match="approvals must be"):
        McpProxy(["python"], policy=policy, approvals="ask")


def test_proxy_run_reports_missing_server_binary(tmp_path: Path) -> None:
    policy = load_policy(MCP_POLICY)
    proxy = McpProxy(
        [str(tmp_path / "does-not-exist.exe")],
        policy=policy,
        receipt_path=tmp_path / "r.jsonl",
    )
    with pytest.raises(McpProxyError, match="cannot start MCP server"):
        proxy.run()
    # The ledger is only created after a successful spawn.
    assert not (tmp_path / "r.jsonl").exists()


# ---------------------------------------------------------------------------
# Unit coverage for the internal pipe/serve edge paths (no child process)
# ---------------------------------------------------------------------------


def _response(value: dict[str, Any]) -> Any:
    def forward(_name: str, _args: dict[str, Any]) -> dict[str, Any]:
        return value

    return forward


def test_forwarding_tool_name_errors_and_result() -> None:
    proxy = McpProxy(["unused"], policy=load_policy(MCP_POLICY))
    tool = _ForwardingTool(proxy, "echo_args", "echo_args")
    assert tool.name == "echo_args"

    seen: list[tuple[str, dict[str, Any]]] = []

    def capturing(name: str, args: dict[str, Any]) -> dict[str, Any]:
        seen.append((name, args))
        return {"error": {"code": -32000, "message": "boom"}}

    proxy._forward_tool_call = capturing  # type: ignore[method-assign]
    with pytest.raises(McpProxyError, match="server error -32000: boom"):
        tool.run({})
    assert seen == [("echo_args", {})]

    proxy._forward_tool_call = _response({"error": "plain"})  # type: ignore[method-assign]
    with pytest.raises(McpProxyError, match="server error None: plain"):
        tool.run({})

    proxy._forward_tool_call = _response({"jsonrpc": "2.0", "id": "x"})  # type: ignore[method-assign]
    with pytest.raises(McpProxyError, match="neither 'result' nor 'error'"):
        tool.run({})

    proxy._forward_tool_call = _response(  # type: ignore[method-assign]
        {"result": {"content": [{"type": "text", "text": "hello"}]}}
    )
    result = tool.run({})
    assert isinstance(result, ToolResult)
    assert result.output == "hello"
    assert result.trust is Trust.UNTRUSTED


class _FailReader:
    def readline(self) -> str:
        raise OSError("pipe gone")


class _BrokenWriter(io.StringIO):
    def write(self, _text: str) -> int:
        raise BrokenPipeError("client closed")


class _SlowProc:
    def __init__(self) -> None:
        self.calls = 0
        self.terminated = False

    def wait(self, timeout: float | None = None) -> int:
        self.calls += 1
        if self.calls == 1:
            raise subprocess.TimeoutExpired(cmd="mcp", timeout=timeout or 0)
        return 0

    def terminate(self) -> None:
        self.terminated = True


def test_child_pipe_helpers_and_shutdown_timeout() -> None:
    proxy = McpProxy(["unused"], policy=load_policy(MCP_POLICY))
    with pytest.raises(McpProxyError, match="MCP server is not running"):
        proxy._write_child({"jsonrpc": "2.0"})
    with pytest.raises(McpProxyError, match="MCP server is not running"):
        proxy._read_child()

    proxy._child_in = io.StringIO()
    proxy._write_child({"jsonrpc": "2.0", "id": 1})
    assert proxy._child_in is not None
    assert json.loads(proxy._child_in.getvalue()) == {"jsonrpc": "2.0", "id": 1}

    proxy._child_out = io.StringIO('\n  \n{"jsonrpc": "2.0", "id": 9}\n')
    assert proxy._read_child() == {"jsonrpc": "2.0", "id": 9}
    assert proxy._read_child() is None

    proxy._child_out = io.StringIO("not json\n")
    with pytest.raises(McpProxyError, match="invalid JSON from MCP server"):
        proxy._read_child()
    proxy._child_out = io.StringIO("[1, 2]\n")
    with pytest.raises(McpProxyError, match="non-object JSON-RPC message"):
        proxy._read_child()
    proxy._child_out = _FailReader()  # type: ignore[assignment]
    with pytest.raises(McpProxyError, match="cannot read from MCP server"):
        proxy._read_child()

    out = io.StringIO()
    proxy._stdout = out
    proxy._child_out = io.StringIO(
        '{"jsonrpc": "2.0", "method": "notifications/progress", "params": {}}\n'
        '{"jsonrpc": "2.0", "id": "stale", "result": {}}\n'
        '{"jsonrpc": "2.0", "id": "req-1", "result": {"ok": true}}\n'
    )
    reply = proxy._wait_for_id("req-1")
    assert reply == {"jsonrpc": "2.0", "id": "req-1", "result": {"ok": True}}
    relayed = out.getvalue().splitlines()
    assert len(relayed) == 1
    assert json.loads(relayed[0])["method"] == "notifications/progress"
    assert proxy._wait_for_id("req-2") is None  # EOF

    slow = _SlowProc()
    proxy._child_in = io.StringIO()
    proxy._child_out = io.StringIO()
    proxy._proc = slow  # type: ignore[assignment]
    proxy._shutdown()
    assert slow.terminated is True
    assert slow.calls == 2
    assert proxy._proc is None
    assert proxy._child_in is None
    assert proxy._child_out is None


def test_tools_call_notifications_default_args_and_invalid_params() -> None:
    proxy = McpProxy(["unused"], policy=load_policy(MCP_POLICY))
    proxy._stdout = io.StringIO()
    proxy._child_in = io.StringIO()
    child_result = '{"content": [{"type": "text", "text": "sent"}], "isError": false}'
    proxy._child_out = io.StringIO(
        f'{{"jsonrpc": "2.0", "id": "__taintgate_1", "result": {child_result}}}\n'
    )
    # tools/call notification with omitted arguments -> mediated, forwarded
    # with {}, no client reply.
    notification = {
        "jsonrpc": "2.0",
        "method": "tools/call",
        "params": {"name": "echo_args"},
    }
    assert proxy._handle_message(json.dumps(notification)) is None
    assert proxy._child_in is not None
    forwarded = json.loads(proxy._child_in.getvalue())
    assert forwarded["method"] == "tools/call"
    assert forwarded["params"] == {"name": "echo_args", "arguments": {}}

    # arguments: null is treated as {} and the child result is relayed.
    proxy._child_out = io.StringIO(
        f'{{"jsonrpc": "2.0", "id": "__taintgate_2", "result": {child_result}}}\n'
    )
    reply = proxy._handle_message(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {"name": "echo_args", "arguments": None},
            }
        )
    )
    assert reply is not None
    assert reply["id"] == 7
    assert reply["result"] == json.loads(child_result)

    # Malformed params: notifications produce no reply and nothing is
    # forwarded; requests get JSON-RPC -32602. No ledger -> no receipts.
    before = proxy._child_in.getvalue()
    bad_name = {"jsonrpc": "2.0", "method": "tools/call", "params": {}}
    assert proxy._handle_message(json.dumps(bad_name)) is None
    bad_args = {
        "jsonrpc": "2.0",
        "id": 8,
        "method": "tools/call",
        "params": {"name": "echo_args", "arguments": "nope"},
    }
    reply = proxy._handle_message(json.dumps(bad_args))
    assert reply is not None
    assert reply["error"]["code"] == -32602
    assert "params.arguments" in reply["error"]["message"]
    assert proxy._child_in.getvalue() == before


def test_executed_allow_without_child_result_is_internal_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    proxy = McpProxy(["unused"], policy=load_policy(MCP_POLICY))

    def fake_run(self: Any, _args: Mapping[str, Any]) -> ToolResult:
        return ToolResult(output="ok", trust=Trust.TRUSTED)

    monkeypatch.setattr(_ForwardingTool, "run", fake_run)
    reply = proxy._handle_message(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "echo_args", "arguments": {}},
            }
        )
    )
    assert reply is not None
    assert reply["error"]["code"] == -32603
    assert "returned no result" in reply["error"]["message"]


def test_serve_skips_blank_lines_and_handles_child_eof() -> None:
    proxy = McpProxy(["unused"], policy=load_policy(MCP_POLICY))
    out = io.StringIO()
    proxy._stdout = out
    proxy._stdin = io.StringIO("\n\n")
    assert proxy._serve() == 0
    assert out.getvalue() == ""

    out = io.StringIO()
    proxy._stdout = out
    proxy._child_in = io.StringIO()
    proxy._child_out = io.StringIO("")  # EOF before answering
    proxy._stdin = io.StringIO('{"jsonrpc": "2.0", "id": 5, "method": "ping"}\n')
    assert proxy._serve() == 0
    reply = json.loads(out.getvalue())
    assert reply["id"] == 5
    assert reply["error"]["code"] == -32603
    assert "closed stdout" in reply["error"]["message"]


def test_serve_stops_on_broken_client_pipe() -> None:
    # A parse-error reply written to a closed client pipe stops cleanly.
    proxy = McpProxy(["unused"], policy=load_policy(MCP_POLICY))
    proxy._stdout = _BrokenWriter()
    proxy._stdin = io.StringIO("not json\n")
    assert proxy._serve() == 0

    # A passthrough request with no child: the error reply also hits a broken
    # pipe -> clean stop instead of a traceback.
    proxy = McpProxy(["unused"], policy=load_policy(MCP_POLICY))
    proxy._stdout = _BrokenWriter()
    proxy._stdin = io.StringIO('{"jsonrpc": "2.0", "id": 1, "method": "ping"}\n')
    proxy._child_in = None
    assert proxy._serve() == 0

    # Invalid JSON never touches the child, even when the child is gone.
    proxy = McpProxy(["unused"], policy=load_policy(MCP_POLICY))
    out = io.StringIO()
    proxy._stdout = out
    proxy._child_in = None
    proxy._stdin = io.StringIO("not json\n")
    assert proxy._serve() == 0
    assert json.loads(out.getvalue())["error"]["code"] == -32700
