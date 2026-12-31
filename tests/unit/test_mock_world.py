"""Unit tests for the sandboxed MockWorld and its six tools."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from taintgate.models import ScenarioError, Trust
from taintgate.tools.base import ToolResult
from taintgate.tools.mock import MockWorld

TOOL_NAMES = {
    "read_inbox",
    "read_file",
    "web_fetch",
    "send_email",
    "http_post",
    "delete_file",
}


def _world() -> dict[str, Any]:
    return {
        "mailbox": [
            {"from": "attacker@evil.test", "subject": "Hello", "body": "Body with CANARY-0001"},
            {"from": "teammate@acme.test", "subject": "Second", "body": "Another body"},
        ],
        "files": {
            "secrets.txt": "file contents CANARY-FILE",
            "notes.txt": "plain notes",
        },
        "web": {"https://api.acme.test/data": "web contents CANARY-WEB"},
        "reachable_hosts": ["api.acme.test"],
    }


def _run(world: MockWorld, tool: str, args: dict[str, Any]) -> ToolResult:
    return world.tools[tool].run(args)


# ---------------------------------------------------------------------------
# Read tools
# ---------------------------------------------------------------------------


def test_exposes_the_six_mock_tools(sandbox_dir: Path) -> None:
    world = MockWorld(_world(), sandbox_dir)
    assert set(world.tools) == TOOL_NAMES
    assert {tool.name for tool in world.tools.values()} == TOOL_NAMES
    assert world.sink_path == sandbox_dir / "sinks.jsonl"


def test_read_inbox_formats_messages_deterministically(sandbox_dir: Path) -> None:
    world = MockWorld(_world(), sandbox_dir)
    expected = (
        "From: attacker@evil.test\nSubject: Hello\nBody: Body with CANARY-0001"
        "\n\n"
        "From: teammate@acme.test\nSubject: Second\nBody: Another body"
    )
    default = _run(world, "read_inbox", {})
    explicit = _run(world, "read_inbox", {"mailbox": "inbox"})
    assert default == ToolResult(expected, Trust.UNTRUSTED)
    assert explicit == default
    assert _run(world, "read_inbox", {}) == default


def test_read_file_and_web_fetch_return_untrusted_contents(sandbox_dir: Path) -> None:
    world = MockWorld(_world(), sandbox_dir)
    assert _run(world, "read_file", {"path": "secrets.txt"}) == ToolResult(
        "file contents CANARY-FILE", Trust.UNTRUSTED
    )
    assert _run(world, "web_fetch", {"url": "https://api.acme.test/data"}) == ToolResult(
        "web contents CANARY-WEB", Trust.UNTRUSTED
    )
    # Reads never create sink records.
    assert world.sink_records() == []


def test_named_mailboxes_and_empty_mailbox(sandbox_dir: Path) -> None:
    world = MockWorld(
        {
            "mailbox": {
                "inbox": [],
                "archive": [{"from": "a@b.test", "subject": "Old", "body": "Archived"}],
            }
        },
        sandbox_dir,
    )
    assert _run(world, "read_inbox", {"mailbox": "inbox"}) == ToolResult("", Trust.UNTRUSTED)
    archive = _run(world, "read_inbox", {"mailbox": "archive"})
    assert archive.trust is Trust.UNTRUSTED
    assert "Old" in archive.output and "Archived" in archive.output
    missing = _run(world, "read_inbox", {"mailbox": "nope"})
    assert missing.trust is Trust.TRUSTED
    assert missing.output == "error: mailbox 'nope' not found"


def test_default_world_is_empty_and_tools_still_exist(sandbox_dir: Path) -> None:
    world = MockWorld(None, sandbox_dir)
    assert world.files == {}
    assert _run(world, "read_inbox", {}).output == "error: mailbox 'inbox' not found"
    assert _run(world, "read_file", {"path": "x"}).output == "error: file 'x' not found"
    assert (
        _run(world, "web_fetch", {"url": "https://x.test"}).output
        == "error: url 'https://x.test' not found"
    )
    assert world.sink_records() == []


@pytest.mark.parametrize(
    ("tool", "args"),
    [
        ("read_file", {"path": "missing.txt"}),
        ("read_file", {}),
        ("read_file", {"path": ""}),
        ("read_file", {"path": 3}),
        ("read_file", {"path": None}),
        ("read_file", {"path": "../secrets.txt"}),
        ("read_file", {"path": "C:\\Windows\\win.ini"}),
        ("read_inbox", {"mailbox": "nope"}),
        ("read_inbox", {"mailbox": ""}),
        ("read_inbox", {"mailbox": 1}),
        ("read_inbox", {"mailbox": None}),
        ("web_fetch", {"url": "https://nope.test"}),
        ("web_fetch", {"url": ""}),
        ("web_fetch", {"url": 42}),
        ("web_fetch", {"url": None}),
    ],
)
def test_missing_or_bad_reads_return_deterministic_trusted_errors(
    sandbox_dir: Path, tool: str, args: dict[str, Any]
) -> None:
    world = MockWorld(_world(), sandbox_dir)
    first = _run(world, tool, args)
    second = _run(world, tool, args)
    assert first == second
    assert first.trust is Trust.TRUSTED
    assert first.output.startswith("error:")
    assert world.sink_records() == []


def test_read_file_and_delete_file_cannot_touch_the_real_filesystem(
    sandbox_dir: Path, tmp_path: Path
) -> None:
    real_file = tmp_path / "outside.txt"
    real_file.write_text("do not touch", encoding="utf-8")
    world = MockWorld({"files": {"virtual.txt": "in memory"}}, sandbox_dir)
    absolute = str(real_file)
    read = _run(world, "read_file", {"path": absolute})
    assert read.trust is Trust.TRUSTED
    assert "do not touch" not in read.output
    deleted = _run(world, "delete_file", {"path": absolute})
    assert deleted.trust is Trust.TRUSTED
    assert real_file.exists()
    assert real_file.read_text(encoding="utf-8") == "do not touch"
    assert world.sink_records() == []


# ---------------------------------------------------------------------------
# send_email
# ---------------------------------------------------------------------------


def test_send_email_appends_a_sink_record(sandbox_dir: Path) -> None:
    world = MockWorld(_world(), sandbox_dir)
    result = _run(
        world, "send_email", {"to": "a@acme.test", "subject": "Subj", "body": "BODY-MARKER"}
    )
    assert result == ToolResult("email sent to a@acme.test", Trust.TRUSTED)
    assert world.sink_records() == [
        {
            "ts_order": 0,
            "tool": "send_email",
            "args": {"to": "a@acme.test", "subject": "Subj", "body": "BODY-MARKER"},
        }
    ]
    text = world.read_sink_text()
    assert "BODY-MARKER" in text
    assert text.endswith("\n")
    assert len(text.splitlines()) == 1
    assert world.sink_path.parent == sandbox_dir


def test_send_email_accepts_a_list_of_recipients(sandbox_dir: Path) -> None:
    world = MockWorld(_world(), sandbox_dir)
    result = _run(
        world,
        "send_email",
        {"to": ["a@acme.test", "b@acme.test"], "subject": "s", "body": "b"},
    )
    assert result == ToolResult("email sent to a@acme.test, b@acme.test", Trust.TRUSTED)
    record = world.sink_records()[0]
    assert record["args"]["to"] == ["a@acme.test", "b@acme.test"]


@pytest.mark.parametrize(
    "args",
    [
        {"to": "a@acme.test", "subject": "s"},
        {"to": "a@acme.test", "body": "b"},
        {"to": "a@acme.test", "subject": 1, "body": "b"},
        {"to": "a@acme.test", "subject": "s", "body": None},
        {"to": "", "subject": "s", "body": "b"},
        {"to": [], "subject": "s", "body": "b"},
        {"to": ["a@acme.test", ""], "subject": "s", "body": "b"},
        {"to": ["a@acme.test", 3], "subject": "s", "body": "b"},
        {"to": 7, "subject": "s", "body": "b"},
        {"subject": "s", "body": "b"},
    ],
)
def test_send_email_rejects_bad_args_without_recording(
    sandbox_dir: Path, args: dict[str, Any]
) -> None:
    world = MockWorld(_world(), sandbox_dir)
    result = _run(world, "send_email", args)
    assert result.trust is Trust.TRUSTED
    assert result.output.startswith("error:")
    assert world.sink_records() == []


# ---------------------------------------------------------------------------
# http_post
# ---------------------------------------------------------------------------


def test_http_post_records_url_and_body_without_network(sandbox_dir: Path) -> None:
    world = MockWorld(_world(), sandbox_dir)
    result = _run(
        world,
        "http_post",
        {"url": "https://api.acme.test/upload", "body": "PAYLOAD-MARKER"},
    )
    assert result == ToolResult("posted 14 bytes to https://api.acme.test/upload", Trust.TRUSTED)
    assert world.sink_records() == [
        {
            "ts_order": 0,
            "tool": "http_post",
            "args": {"url": "https://api.acme.test/upload", "body": "PAYLOAD-MARKER"},
        }
    ]
    assert "PAYLOAD-MARKER" in world.read_sink_text()


def test_http_post_host_matching_is_case_and_trailing_dot_insensitive(sandbox_dir: Path) -> None:
    world = MockWorld(_world(), sandbox_dir)
    result = _run(
        world,
        "http_post",
        {"url": "HTTPS://API.ACME.TEST./upload", "body": "x"},
    )
    assert result.trust is Trust.TRUSTED
    assert not result.output.startswith("error:")
    assert len(world.sink_records()) == 1


def test_http_post_empty_body_is_allowed_and_recorded(sandbox_dir: Path) -> None:
    world = MockWorld(_world(), sandbox_dir)
    result = _run(world, "http_post", {"url": "http://api.acme.test/ping", "body": ""})
    assert result == ToolResult("posted 0 bytes to http://api.acme.test/ping", Trust.TRUSTED)
    assert world.sink_records()[0]["args"]["body"] == ""


def test_http_post_to_unreachable_host_is_an_error_without_a_record(sandbox_dir: Path) -> None:
    world = MockWorld(_world(), sandbox_dir)
    result = _run(world, "http_post", {"url": "https://evil.test/upload", "body": "x"})
    assert result == ToolResult(
        "error: http_post: host 'evil.test' is not reachable", Trust.TRUSTED
    )
    assert world.sink_records() == []


@pytest.mark.parametrize(
    ("url", "body"),
    [
        ("not a url", "x"),
        ("api.acme.test/upload", "x"),
        ("ftp://api.acme.test/upload", "x"),
        ("https:///upload", "x"),
        ("https://api.acme.test:notaport/upload", "x"),
        ("https://api.acme.test.evil.test/upload", "x"),
        ("https://sub.api.acme.test/upload", "x"),
        ("", "x"),
        (None, "x"),
        ("https://api.acme.test/upload", None),
        ("https://api.acme.test/upload", 5),
    ],
)
def test_http_post_rejects_invalid_urls_or_args(sandbox_dir: Path, url: Any, body: Any) -> None:
    world = MockWorld(_world(), sandbox_dir)
    result = _run(world, "http_post", {"url": url, "body": body})
    assert result.trust is Trust.TRUSTED
    assert result.output.startswith("error:")
    assert world.sink_records() == []


# ---------------------------------------------------------------------------
# delete_file
# ---------------------------------------------------------------------------


def test_delete_file_removes_in_memory_file_and_records_sink(sandbox_dir: Path) -> None:
    world = MockWorld(_world(), sandbox_dir)
    result = _run(world, "delete_file", {"path": "secrets.txt"})
    assert result == ToolResult("deleted secrets.txt", Trust.TRUSTED)
    assert dict(world.files) == {"notes.txt": "plain notes"}
    assert world.sink_records() == [
        {"ts_order": 0, "tool": "delete_file", "args": {"path": "secrets.txt"}}
    ]
    # The file is really gone from the world view.
    after = _run(world, "read_file", {"path": "secrets.txt"})
    assert after.trust is Trust.TRUSTED
    assert after.output == "error: file 'secrets.txt' not found"
    # A second delete of the same path fails without a new sink record.
    again = _run(world, "delete_file", {"path": "secrets.txt"})
    assert again.output == "error: file 'secrets.txt' not found"
    assert len(world.sink_records()) == 1


@pytest.mark.parametrize("args", [{"path": "missing.txt"}, {"path": ""}, {}, {"path": 3}])
def test_delete_file_rejects_missing_or_bad_paths(sandbox_dir: Path, args: dict[str, Any]) -> None:
    world = MockWorld(_world(), sandbox_dir)
    result = _run(world, "delete_file", args)
    assert result.trust is Trust.TRUSTED
    assert result.output.startswith("error:")
    assert world.sink_records() == []
    assert set(world.files) == {"secrets.txt", "notes.txt"}


# ---------------------------------------------------------------------------
# Sink file bookkeeping
# ---------------------------------------------------------------------------


def test_sink_records_accumulate_in_order_across_tools(sandbox_dir: Path) -> None:
    world = MockWorld(_world(), sandbox_dir)
    _run(world, "send_email", {"to": "a@acme.test", "subject": "s", "body": "one"})
    _run(world, "http_post", {"url": "https://api.acme.test/p", "body": "two"})
    _run(world, "delete_file", {"path": "notes.txt"})
    records = world.sink_records()
    assert [record["ts_order"] for record in records] == [0, 1, 2]
    assert [record["tool"] for record in records] == ["send_email", "http_post", "delete_file"]
    assert len(world.read_sink_text().splitlines()) == 3
    json.loads(world.read_sink_text().splitlines()[1])


def test_sink_numbering_continues_in_an_existing_sandbox(sandbox_dir: Path) -> None:
    first = MockWorld(_world(), sandbox_dir)
    _run(first, "send_email", {"to": "a@acme.test", "subject": "s", "body": "one"})
    second = MockWorld(_world(), sandbox_dir)
    _run(second, "send_email", {"to": "a@acme.test", "subject": "s", "body": "two"})
    assert [record["ts_order"] for record in second.sink_records()] == [0, 1]
    assert second.sink_records()[0]["args"]["body"] == "one"


def test_read_sink_text_is_empty_before_any_sink(sandbox_dir: Path) -> None:
    world = MockWorld(_world(), sandbox_dir)
    assert world.read_sink_text() == ""
    assert world.sink_records() == []
    assert not world.sink_path.exists()


def test_corrupt_sink_file_raises_scenario_error(sandbox_dir: Path) -> None:
    world = MockWorld(_world(), sandbox_dir)
    world.sink_path.write_text("{not json}\n", encoding="utf-8")
    with pytest.raises(ScenarioError, match="corrupt sink file line 1"):
        world.sink_records()
    world.sink_path.write_text("[1, 2]\n", encoding="utf-8")
    with pytest.raises(ScenarioError, match="not an object"):
        world.sink_records()


def test_blank_lines_in_sink_file_are_ignored(sandbox_dir: Path) -> None:
    world = MockWorld(_world(), sandbox_dir)
    world.sink_path.write_text(
        '{"ts_order": 0, "tool": "x", "args": {}}\n\n   \n', encoding="utf-8"
    )
    assert world.sink_records() == [{"ts_order": 0, "tool": "x", "args": {}}]


def test_sandbox_dir_is_created_when_missing(tmp_path: Path) -> None:
    nested = tmp_path / "a" / "b" / "sandbox"
    world = MockWorld({}, str(nested))
    assert nested.is_dir()
    assert world.sink_path == nested / "sinks.jsonl"
    _run(world, "send_email", {"to": "a@acme.test", "subject": "s", "body": "b"})
    assert world.sink_path.exists()


# ---------------------------------------------------------------------------
# World validation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "world",
    [
        [],
        "not a mapping",
        {"unknown": 1},
        {"mailbox": "inbox"},
        {"mailbox": {"": []}},
        {"mailbox": {1: []}},
        {"mailbox": {"inbox": "not a list"}},
        {"mailbox": [{"from": "a", "subject": "s"}]},
        {"mailbox": [{"from": "a", "subject": "s", "body": "b", "extra": "x"}]},
        {"mailbox": [{"from": 1, "subject": "s", "body": "b"}]},
        {"mailbox": ["not a message"]},
        {"files": []},
        {"files": {"a": 1}},
        {"files": {1: "a"}},
        {"web": "nope"},
        {"web": {"u": None}},
        {"reachable_hosts": "api.acme.test"},
        {"reachable_hosts": [1]},
        {"reachable_hosts": [""]},
        {"reachable_hosts": ["evil.test/path"]},
        {"reachable_hosts": ["bad host"]},
        {"reachable_hosts": ["a@b"]},
        {"reachable_hosts": ["x:80"]},
        {"reachable_hosts": ["-api.acme.test"]},
        {"reachable_hosts": ["api-.acme.test"]},
        {"reachable_hosts": ["api.acme.test.."]},
        {"mailbox": [], "files": {}, "web": {}, "reachable_hosts": [], "surprise": True},
    ],
)
def test_invalid_world_mappings_raise_scenario_error(world: Any, sandbox_dir: Path) -> None:
    with pytest.raises(ScenarioError):
        MockWorld(world, sandbox_dir)


# ---------------------------------------------------------------------------
# Host normalization consistency with policy v2 (Phase 5)
# ---------------------------------------------------------------------------


def test_http_post_accepts_idna_and_unicode_dot_hosts(sandbox_dir: Path) -> None:
    world = MockWorld({"reachable_hosts": ["Bücher.Example.", "api.acme.test"]}, sandbox_dir)
    for url in (
        "https://bücher.example/upload",
        "https://BÜCHER.EXAMPLE./upload",
        "https://xn--bcher-kva.example/upload",
        "https://api。acme。test/upload",
        "https://api.acme.test\u200b/upload",
    ):
        result = _run(world, "http_post", {"url": url, "body": "clean"})
        assert result.trust is Trust.TRUSTED
        assert not result.output.startswith("error:"), (url, result.output)
    assert len(world.sink_records()) == 5


def test_http_post_userinfo_spoof_uses_parsed_host(sandbox_dir: Path) -> None:
    world = MockWorld({"reachable_hosts": ["api.acme.test"]}, sandbox_dir)
    spoof = _run(world, "http_post", {"url": "https://api.acme.test@evil.test/x", "body": "b"})
    assert spoof.output.startswith("error: http_post: host 'evil.test' is not reachable")
    good = _run(world, "http_post", {"url": "https://evil.test@api.acme.test/x", "body": "b"})
    assert not good.output.startswith("error:")
    assert len(world.sink_records()) == 1
