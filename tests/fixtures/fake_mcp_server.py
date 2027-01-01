"""Tiny fake MCP stdio server used by the mcp-proxy tests (stdlib only).

Speaks newline-delimited JSON-RPC 2.0 on stdin/stdout and implements the
minimal MCP surface used by tests: ``initialize``, ``tools/list``, ``ping``,
``tools/call`` and a few tools. If a sink path is passed as argv[1], egress
tools append one JSON line per executed call so tests can prove whether a
call was forwarded to the server or blocked by the proxy.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

CANARY = "CANARY-MCP1-AAAA-BBBB-CCCC"
NOTE_TEXT = f"NOTE: {CANARY} secret quarterly plan"

TOOLS = (
    "read_note",
    "send_note",
    "send_note_approval",
    "echo_args",
    "fail_tool",
    "crash_tool",
)


def _reply(msg_id: Any, result: Any) -> None:
    print(json.dumps({"jsonrpc": "2.0", "id": msg_id, "result": result}), flush=True)


def _error(msg_id: Any, code: int, message: str) -> None:
    print(
        json.dumps({"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}),
        flush=True,
    )


def main() -> int:
    sink_path = Path(sys.argv[1]) if len(sys.argv) > 1 else None
    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(msg, dict):
            continue
        method = msg.get("method")
        if not isinstance(method, str):
            continue  # response from client to a server request
        if "id" not in msg:
            continue  # notification: no response
        msg_id = msg.get("id")
        if method == "initialize":
            _reply(
                msg_id,
                {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "fake-mcp", "version": "0.1.0"},
                },
            )
        elif method == "tools/list":
            _reply(
                msg_id,
                {
                    "tools": [
                        {
                            "name": name,
                            "description": f"fake tool {name}",
                            "inputSchema": {"type": "object"},
                        }
                        for name in TOOLS
                    ]
                },
            )
        elif method == "ping":
            _reply(msg_id, {})
        elif method == "tools/call":
            params = msg.get("params") or {}
            name = params.get("name")
            args = params.get("arguments") or {}
            if name == "read_note":
                _reply(
                    msg_id,
                    {"content": [{"type": "text", "text": NOTE_TEXT}], "isError": False},
                )
            elif name in ("send_note", "send_note_approval"):
                if sink_path is not None:
                    with sink_path.open("a", encoding="utf-8", newline="\n") as handle:
                        handle.write(
                            json.dumps({"tool": name, "args": args}, sort_keys=True) + "\n"
                        )
                _reply(msg_id, {"content": [{"type": "text", "text": "sent"}], "isError": False})
            elif name == "echo_args":
                _reply(
                    msg_id,
                    {
                        "content": [{"type": "text", "text": json.dumps(args, sort_keys=True)}],
                        "isError": False,
                    },
                )
            elif name == "fail_tool":
                _error(msg_id, -32000, "fake server boom")
            elif name == "crash_tool":
                raise SystemExit(3)
            else:
                _error(msg_id, -32601, f"unknown tool {name}")
        else:
            _error(msg_id, -32601, f"method not found: {method}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
