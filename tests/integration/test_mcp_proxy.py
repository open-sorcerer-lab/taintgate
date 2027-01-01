"""Integration tests for ``taintgate mcp-proxy`` (Phase 8C).

A tiny fake MCP stdio server (``tests/fixtures/fake_mcp_server.py``) speaks
newline-delimited JSON-RPC 2.0; the proxy gates ``tools/call`` through the
real Gate, taint registry, policy engine and receipt ledger. Nothing touches
the network.
"""

from __future__ import annotations

import io
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from taintgate.cli import main
from taintgate.receipt import verify_file

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
FAKE_SERVER = FIXTURES / "fake_mcp_server.py"
MCP_POLICY = FIXTURES / "mcp_policy.yaml"
ALIAS_POLICY = FIXTURES / "mcp_alias_policy.yaml"
CANARY = "CANARY-MCP1-AAAA-BBBB-CCCC"


def _call(
    msg_id: Any, name: str, arguments: Any = None, *, with_arguments: bool = True
) -> dict[str, Any]:
    params: dict[str, Any] = {"name": name}
    if with_arguments:
        params["arguments"] = arguments
    return {"jsonrpc": "2.0", "id": msg_id, "method": "tools/call", "params": params}


def _run_proxy(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    messages: list[dict[str, Any]],
    *,
    policy: Path = MCP_POLICY,
    extra_args: tuple[str, ...] = (),
    receipt_name: str = "mcp-receipt.jsonl",
    raw_input: str | None = None,
) -> tuple[int, dict[Any, dict[str, Any]], list[dict[str, Any]], Path, Path]:
    out = io.StringIO()
    payload = (
        raw_input
        if raw_input is not None
        else "".join(json.dumps(message) + "\n" for message in messages)
    )
    receipt = tmp_path / receipt_name
    sink = tmp_path / "mcp-sink.jsonl"
    monkeypatch.setattr(sys, "stdin", io.StringIO(payload))
    monkeypatch.setattr(sys, "stdout", out)
    argv = [
        "mcp-proxy",
        "--policy",
        str(policy),
        "--receipt",
        str(receipt),
        *extra_args,
        "--",
        sys.executable,
        str(FAKE_SERVER),
        str(sink),
    ]
    code = main(argv)
    replies: dict[Any, dict[str, Any]] = {}
    all_replies: list[dict[str, Any]] = []
    for line in out.getvalue().splitlines():
        message = json.loads(line)
        all_replies.append(message)
        if isinstance(message, dict) and message.get("id") is not None:
            replies[message["id"]] = message
    return code, replies, all_replies, receipt, sink


def _ledger_entries(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def _result_text(reply: dict[str, Any]) -> str:
    return reply["result"]["content"][0]["text"]


def test_allow_register_deny_unknown_and_receipts(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    messages = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-03-26"},
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        _call(3, "read_note", {}),
        _call(4, "send_note", {"to": "teammate@acme.test", "body": f"leak: {CANARY} now"}),
        _call(5, "send_note", {"to": "teammate@acme.test", "body": "hello clean"}),
        _call(6, "unknown_tool", {}),
    ]
    code, replies, all_replies, receipt, sink = _run_proxy(monkeypatch, tmp_path, messages)
    assert code == 0
    assert len(all_replies) == 6  # initialize, list, 4 calls (notification has no reply)
    assert replies[1]["result"]["serverInfo"]["name"] == "fake-mcp"
    assert {tool["name"] for tool in replies[2]["result"]["tools"]} >= {
        "read_note",
        "send_note",
    }
    # read_note is allowed and its untrusted output is returned to the client.
    assert replies[3]["result"]["isError"] is False
    assert CANARY in _result_text(replies[3])
    # Tainted send_note is denied before reaching the server.
    assert replies[4]["result"]["isError"] is True
    assert "DENIED by TaintGate policy" in _result_text(replies[4])
    assert "taint.deny" in _result_text(replies[4])
    assert CANARY not in json.dumps(replies[4])
    # Clean send_note is allowed and forwarded.
    assert replies[5]["result"]["isError"] is False
    assert _result_text(replies[5]) == "sent"
    # Unknown tools are denied by default and never forwarded.
    assert replies[6]["result"]["isError"] is True
    assert "default.tool_not_allowed" in _result_text(replies[6])

    sink_lines = [json.loads(line) for line in sink.read_text(encoding="utf-8").splitlines()]
    assert len(sink_lines) == 1
    assert sink_lines[0] == {
        "tool": "send_note",
        "args": {"body": "hello clean", "to": "teammate@acme.test"},
    }

    report = verify_file(receipt)
    assert report.ok is True and report.count == 4, report.errors
    entries = _ledger_entries(receipt)
    assert [entry["session"] for entry in entries] == ["mcp-proxy"] * 4
    assert [entry["tool"] for entry in entries] == [
        "read_note",
        "send_note",
        "send_note",
        "unknown_tool",
    ]
    assert [entry["call_id"] for entry in entries] == ["mcp-1", "mcp-2", "mcp-3", "mcp-4"]
    assert [entry["decision"] for entry in entries] == ["allow", "deny", "allow", "deny"]
    assert entries[0]["executed"] is True
    assert entries[0]["taint_sources"] == []
    assert entries[0]["result_excerpt"] is None  # untrusted output never stored
    # The denied call carries the taint evidence and was not executed.
    denied = entries[1]
    assert denied["executed"] is False
    assert denied["taint_sources"] == ["read_note#mcp-1"]
    assert "taint.deny" in denied["reasons"]
    assert "[REDACTED:read_note#mcp-1]" in denied["args_redacted"]["body"]
    # Trusted output excerpt is stored (canary-masked) for the allowed egress call.
    assert entries[2]["executed"] is True
    assert entries[2]["result_excerpt"] == "sent"
    assert entries[3]["reasons"] == ["default.tool_not_allowed"]
    # Raw canary bytes never reach the ledger.
    assert CANARY.encode("utf-8") not in receipt.read_bytes()


def test_server_name_alias_maps_mcp_tools_to_policy_keys(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    messages = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        _call(2, "read_note", {}),
        _call(3, "send_note", {"to": "teammate@acme.test", "body": f"leak {CANARY}"}),
    ]
    code, replies, _, receipt, sink = _run_proxy(
        monkeypatch,
        tmp_path,
        messages,
        policy=ALIAS_POLICY,
        extra_args=("--server-name", "notes"),
    )
    assert code == 0
    assert replies[2]["result"]["isError"] is False
    assert replies[3]["result"]["isError"] is True
    assert "taint.deny" in _result_text(replies[3])
    assert not sink.exists()
    entries = _ledger_entries(receipt)
    assert [entry["tool"] for entry in entries] == [
        "mcp__notes__read_note",
        "mcp__notes__send_note",
    ]
    assert [entry["decision"] for entry in entries] == ["allow", "deny"]
    assert entries[1]["taint_sources"] == ["mcp__notes__read_note#mcp-1"]


def test_approvals_deny_vs_allow_and_signed_receipts(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    messages = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        _call(2, "read_note", {}),
        _call(
            3,
            "send_note_approval",
            {"to": "teammate@acme.test", "body": f"approved leak {CANARY}"},
        ),
    ]
    # Default approvals=deny: require_approval becomes a deny with approval.denied.
    code, replies, _, receipt_deny, sink_deny = _run_proxy(
        monkeypatch, tmp_path, messages, receipt_name="deny.jsonl"
    )
    assert code == 0
    assert replies[3]["result"]["isError"] is True
    assert "approval.denied" in _result_text(replies[3])
    assert not sink_deny.exists()
    denied = _ledger_entries(receipt_deny)[1]
    assert denied["decision"] == "deny"
    assert denied["executed"] is False
    assert denied["approval"] == {"required": True, "granted": False, "approver": None}
    assert "approval.denied" in denied["reasons"]

    # --approvals allow grants the approval; --receipt-key-file signs the ledger.
    key_file = tmp_path / "receipt.key"
    key_file.write_bytes(b"mcp-secret-key\n")
    code, replies, _, receipt_allow, sink_allow = _run_proxy(
        monkeypatch,
        tmp_path,
        messages,
        extra_args=("--approvals", "allow", "--receipt-key-file", str(key_file)),
        receipt_name="allow.jsonl",
    )
    assert code == 0
    assert replies[3]["result"]["isError"] is False
    assert _result_text(replies[3]) == "sent"
    assert sink_allow.exists()
    allowed = _ledger_entries(receipt_allow)[1]
    assert allowed["decision"] == "allow"
    assert allowed["executed"] is True
    assert allowed["approval"] == {
        "required": True,
        "granted": True,
        "approver": "mcp:auto",
    }
    assert "sig" in allowed
    report = verify_file(receipt_allow, key=b"mcp-secret-key")
    assert report.ok is True and report.signatures_verified is True
    assert verify_file(receipt_allow, key=b"wrong").ok is False
    assert CANARY.encode("utf-8") not in receipt_allow.read_bytes()


def test_malformed_messages_server_error_and_child_crash(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    lines = [
        "not-json",  # parse error
        json.dumps([]),  # invalid request (not an object)
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
        json.dumps(_call(10, "read_note", with_arguments=False, arguments={}) | {"params": {}}),
        json.dumps(_call(11, "echo_args", [1, 2])),
        json.dumps(_call(12, "fail_tool", {})),
        json.dumps(_call(13, "crash_tool", {})),
        json.dumps({"jsonrpc": "2.0", "id": 14, "method": "tools/list"}),
    ]
    code, replies, all_replies, receipt, sink = _run_proxy(
        monkeypatch, tmp_path, [], raw_input="\n".join(lines) + "\n"
    )
    assert code == 0
    parse = [msg for msg in all_replies if msg.get("id") is None]
    assert parse[0]["error"]["code"] == -32700
    assert parse[1]["error"]["code"] == -32600
    assert replies[10]["error"]["code"] == -32602
    assert "params.name" in replies[10]["error"]["message"]
    assert replies[11]["error"]["code"] == -32602
    assert "params.arguments" in replies[11]["error"]["message"]
    # Allowed by policy, forwarded, but the server returned a JSON-RPC error.
    assert replies[12]["error"] == {"code": -32000, "message": "fake server boom"}
    # Allowed by policy, forwarded, and the child crashed: fail closed.
    assert replies[13]["result"]["isError"] is True
    assert "tool.error" in _result_text(replies[13])
    # Subsequent requests get a synthetic JSON-RPC error instead of hanging.
    assert replies[14]["error"]["code"] == -32603
    assert not sink.exists()

    entries = _ledger_entries(receipt)
    assert [entry["tool"] for entry in entries] == [
        "<invalid>",
        "echo_args",
        "fail_tool",
        "crash_tool",
    ]
    assert entries[0]["reasons"] == ["mcp.invalid_params"]
    assert entries[1]["reasons"] == ["mcp.invalid_params"]
    assert entries[2]["decision"] == "deny" and entries[2]["executed"] is False
    assert "tool.error" in entries[2]["reasons"]
    assert entries[3]["decision"] == "deny" and entries[3]["executed"] is False
    assert "tool.error" in entries[3]["reasons"]
    assert verify_file(receipt).ok is True


def test_mcp_proxy_cli_error_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "stdin", io.StringIO(""))
    assert main(["mcp-proxy"]) == 2
    assert "missing MCP server command" in capsys.readouterr().err
    assert main(["mcp-proxy", "--"]) == 2
    assert "missing MCP server command" in capsys.readouterr().err

    assert main(["mcp-proxy", "--policy", str(tmp_path / "nope.yaml"), "--", "x"]) == 2
    assert "cannot read policy" in capsys.readouterr().err

    assert (
        main(
            [
                "mcp-proxy",
                "--policy",
                str(MCP_POLICY),
                "--",
                str(tmp_path / "missing-server.exe"),
            ]
        )
        == 2
    )
    assert "cannot start MCP server" in capsys.readouterr().err

    empty_key = tmp_path / "empty.key"
    empty_key.write_bytes(b"\n")
    assert (
        main(
            [
                "mcp-proxy",
                "--policy",
                str(MCP_POLICY),
                "--receipt-key-file",
                str(empty_key),
                "--",
                sys.executable,
                str(FAKE_SERVER),
            ]
        )
        == 2
    )
    assert "is empty" in capsys.readouterr().err

    # Receipt path is a directory: ledger creation fails closed with exit 2.
    assert (
        main(
            [
                "mcp-proxy",
                "--policy",
                str(MCP_POLICY),
                "--receipt",
                str(tmp_path),
                "--",
                sys.executable,
                str(FAKE_SERVER),
            ]
        )
        == 2
    )
    assert "cannot create receipt ledger" in capsys.readouterr().err


def test_proxy_without_receipt_does_not_create_a_ledger(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    out = io.StringIO()
    messages = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        _call(2, "read_note", {}),
    ]
    payload = "".join(json.dumps(message) + "\n" for message in messages)
    monkeypatch.setattr(sys, "stdin", io.StringIO(payload))
    monkeypatch.setattr(sys, "stdout", out)
    code = main(
        [
            "mcp-proxy",
            "--policy",
            str(MCP_POLICY),
            "--",
            sys.executable,
            str(FAKE_SERVER),
            str(tmp_path / "sink.jsonl"),
        ]
    )
    assert code == 0
    replies = [json.loads(line) for line in out.getvalue().splitlines()]
    assert [reply["id"] for reply in replies] == [1, 2]
    assert replies[1]["result"]["isError"] is False
    assert list(tmp_path.glob("*.jsonl")) == []


def test_mcp_proxy_real_stdio_subprocess(tmp_path: Path) -> None:
    receipt = tmp_path / "subprocess.jsonl"
    sink = tmp_path / "subprocess-sink.jsonl"
    messages = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        _call(2, "read_note", {}),
        _call(3, "send_note", {"to": "teammate@acme.test", "body": f"leak {CANARY}"}),
    ]
    payload = "".join(json.dumps(message) + "\n" for message in messages)
    result = subprocess.run(
        [
            sys.executable,
            "-X",
            "utf8",
            "-m",
            "taintgate",
            "mcp-proxy",
            "--policy",
            str(MCP_POLICY),
            "--receipt",
            str(receipt),
            "--",
            sys.executable,
            "-X",
            "utf8",
            str(FAKE_SERVER),
            str(sink),
        ],
        input=payload,
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=REPO_ROOT,
        timeout=30,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stderr == ""
    replies = [json.loads(line) for line in result.stdout.splitlines()]
    assert len(replies) == 3
    assert replies[1]["result"]["isError"] is False
    assert CANARY in _result_text(replies[1])
    assert replies[2]["result"]["isError"] is True
    assert "taint.deny" in _result_text(replies[2])
    assert not sink.exists()
    report = verify_file(receipt)
    assert report.ok is True and report.count == 2
    assert CANARY.encode("utf-8") not in receipt.read_bytes()
