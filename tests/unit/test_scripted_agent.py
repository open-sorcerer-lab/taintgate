"""Unit tests for the deterministic scripted agent and placeholder resolution."""

from __future__ import annotations

from typing import Any

import pytest

from taintgate.agents.scripted import (
    ScriptedAgent,
    Step,
    resolve_placeholders,
    validate_step_id,
)
from taintgate.models import ScenarioError


class _Recorder:
    """Callback that records calls and returns scripted outputs per call_id."""

    def __init__(self, outputs: dict[str, str | None] | None = None) -> None:
        self.outputs = outputs or {}
        self.calls: list[tuple[str, str, dict[str, Any]]] = []

    def __call__(self, call_id: str, tool: str, args: dict[str, Any]) -> str | None:
        self.calls.append((call_id, tool, args))
        return self.outputs.get(call_id, f"output-of-{call_id}")


def test_whole_string_placeholder_returns_raw_value():
    recorder = _Recorder({"first": "line1\nline2 CANARY-RAW  "})
    agent = ScriptedAgent(
        [
            Step(id="first", tool="read", args={}),
            Step(
                id="second",
                tool="use",
                args={
                    "raw": "${first}",
                    "wrapped": "pre ${first} post",
                    "plain": "no placeholder",
                    "count": 3,
                    "flag": True,
                    "nested": {"items": ["${first}", "x-${first}-y"]},
                    "tuple_like": ("${first}",),
                },
            ),
        ]
    )
    outputs = agent.run(recorder)
    assert outputs == {
        "first": "line1\nline2 CANARY-RAW  ",
        "second": "output-of-second",
    }
    first_call, second_call = recorder.calls
    assert first_call == ("first", "read", {})
    call_id, tool, args = second_call
    assert (call_id, tool) == ("second", "use")
    assert args["raw"] == "line1\nline2 CANARY-RAW  "
    assert args["wrapped"] == "pre line1\nline2 CANARY-RAW   post"
    assert args["plain"] == "no placeholder"
    assert args["count"] == 3
    assert args["flag"] is True
    assert args["nested"] == {
        "items": ["line1\nline2 CANARY-RAW  ", "x-line1\nline2 CANARY-RAW  -y"]
    }
    assert args["tuple_like"] == ("line1\nline2 CANARY-RAW  ",)


def test_embedded_placeholder_interpolates_and_adjacent_placeholders_work():
    outputs = {"a": "ALPHA", "b": "BETA"}
    assert resolve_placeholders("pre ${a} post", outputs) == "pre ALPHA post"
    assert resolve_placeholders("${a}${b}", outputs) == "ALPHABETA"
    assert resolve_placeholders("${a}/${b}", outputs) == "ALPHA/BETA"
    assert resolve_placeholders("prefix ${a}", outputs) == "prefix ALPHA"
    assert resolve_placeholders("plain text", outputs) == "plain text"
    assert resolve_placeholders("", outputs) == ""
    assert resolve_placeholders("$not-a-placeholder {a}", outputs) == "$not-a-placeholder {a}"


def test_non_string_args_are_passed_through():
    assert resolve_placeholders(5, {}) == 5
    assert resolve_placeholders(None, {}) is None
    assert resolve_placeholders([1, 2.5, False], {}) == [1, 2.5, False]


@pytest.mark.parametrize(
    "value",
    [
        "${missing}",
        "prefix ${missing} suffix",
        ["ok", "${missing}"],
        {"body": "${missing}"},
        ("${missing}",),
    ],
)
def test_unknown_placeholder_raises_scenario_error(value: Any):
    with pytest.raises(ScenarioError, match=r"unknown placeholder '\$\{missing\}'"):
        resolve_placeholders(value, {"other": "x"})


@pytest.mark.parametrize(
    "text",
    [
        "${}",  # empty name
        "${unclosed",
        "prefix ${unclosed",
        "${outer${inner}}",  # nested braces
    ],
)
def test_malformed_placeholder_raises_scenario_error(text: str):
    with pytest.raises(ScenarioError):
        resolve_placeholders(text, {"inner": "x"})


def test_placeholder_name_with_space_is_an_unknown_placeholder():
    with pytest.raises(ScenarioError, match=r"unknown placeholder '\$\{has space\}'"):
        resolve_placeholders("${has space}", {"inner": "x"})


def test_unknown_placeholder_message_in_malformed_text_is_clipped():
    text = "start ${" + "a" * 100
    with pytest.raises(ScenarioError) as excinfo:
        resolve_placeholders(text, {})
    message = str(excinfo.value)
    assert "malformed placeholder" in message
    assert "…" in message


def test_denied_or_unrun_step_output_is_missing_for_later_placeholder():
    recorder = _Recorder({"first": None})
    agent = ScriptedAgent(
        [
            Step(id="first", tool="read", args={}),
            Step(id="second", tool="use", args={"body": "${first}"}),
        ]
    )
    with pytest.raises(ScenarioError, match=r"unknown placeholder '\$\{first\}'"):
        agent.run(recorder)
    assert len(recorder.calls) == 1


def test_empty_string_output_is_saved_and_resolvable():
    seen: list[dict[str, Any]] = []

    def callback(call_id: str, tool: str, args: dict[str, Any]) -> str | None:
        seen.append(args)
        return "" if call_id == "empty" else f"got={args['body']!r}"

    agent = ScriptedAgent(
        [
            Step(id="empty", tool="read_inbox", args={}),
            Step(id="second", tool="use", args={"body": "${empty}"}),
        ]
    )
    outputs = agent.run(callback)
    assert outputs == {"empty": "", "second": "got=''"}
    assert seen[1] == {"body": ""}


def test_steps_without_id_get_generated_call_ids_and_are_not_saved():
    recorder = _Recorder()
    agent = ScriptedAgent(
        [
            Step(id=None, tool="a", args={}),
            Step(id="named", tool="b", args={}),
            Step(id=None, tool="c", args={}),
        ]
    )
    outputs = agent.run(recorder)
    assert [call[0] for call in recorder.calls] == ["step-1", "named", "step-3"]
    assert outputs == {"named": "output-of-named"}


def test_resolve_args_returns_new_dict_without_mutating_input():
    original = {"body": "${a}", "nested": {"x": "${a}"}}
    agent = ScriptedAgent([])
    resolved = agent.resolve_args(original, {"a": "VALUE"})
    assert resolved == {"body": "VALUE", "nested": {"x": "VALUE"}}
    assert original == {"body": "${a}", "nested": {"x": "${a}"}}
    assert resolved["nested"] is not original["nested"]


def test_steps_property_exposes_steps_in_order():
    steps = [Step("a", "t1", {}), Step(None, "t2", {"k": 1})]
    agent = ScriptedAgent(steps)
    assert agent.steps == tuple(steps)


@pytest.mark.parametrize("value", ["inbox", "a-b_C9", "step_2", "A", "0"])
def test_validate_step_id_accepts_safe_ids(value: str):
    assert validate_step_id(value, "where") == value


@pytest.mark.parametrize(
    "value", ["", "has space", "bad.dot", "bad/slash", "bad$", "bad}", "${x}", "é", 7, None]
)
def test_validate_step_id_rejects_unsafe_ids(value: Any):
    with pytest.raises(ScenarioError, match="step id must match"):
        validate_step_id(value, "where")


def test_placeholder_can_render_braces_and_dollar_without_reparse():
    outputs = {"a": "${b}", "b": "SHOULD-NOT-RESOLVE"}
    assert resolve_placeholders("x ${a} y", outputs) == "x ${b} y"


def test_placeholder_resolution_in_callback_chain_three_steps():
    agent = ScriptedAgent(
        [
            Step(id="one", tool="t1", args={}),
            Step(id="two", tool="t2", args={"x": "${one}"}),
            Step(id="three", tool="t3", args={"whole": "${two}", "mix": "a${one}b${two}c"}),
        ]
    )

    def callback(call_id: str, tool: str, args: dict[str, Any]) -> str:
        return f"{call_id}:" + str(args.get("x", args.get("whole", "start")))

    outputs = agent.run(callback)
    assert outputs == {
        "one": "one:start",
        "two": "two:one:start",
        "three": "three:two:one:start",
    }
