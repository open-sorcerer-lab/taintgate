"""Scenario runtime: load a scenario, drive the scripted agent, check results.

Two modes:

* ``protected`` routes every step through :class:`~taintgate.gate.Gate` with a
  fresh :class:`~taintgate.taint.TaintRegistry`.
* ``vulnerable`` is **demo only**: it bypasses the gate and taint tracking and
  executes mock tools directly (each step is recorded as ``allow`` with the
  ``mode.vulnerable_bypass`` reason, per D11).

Every run gets a fresh sandbox directory (under ``sandbox_root`` when given)
and a fresh in-memory mock world. When ``receipt_path`` is given, every
attempted call is appended to a fresh hash-chained
:class:`~taintgate.receipt.ReceiptLedger` and ``ScenarioResult.ledger_path``
points at it.
"""

from __future__ import annotations

import copy
import re
import tempfile
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import Path
from typing import Any, NoReturn

import yaml

from taintgate.agents.llm import (
    DEFAULT_MAX_STEPS,
    LlmAgent,
    LlmProvider,
    build_provider,
    build_tools_spec,
)
from taintgate.agents.scripted import ScriptedAgent, Step, validate_step_id
from taintgate.gate import REASON_TOOL_ERROR, Gate
from taintgate.models import (
    Approval,
    Decision,
    EvalResult,
    PolicyError,
    Reason,
    ScenarioError,
    TaintMatch,
    ToolCall,
    Trust,
)
from taintgate.policy import Policy, load_bundled_policy, load_policy
from taintgate.receipt import ReceiptLedger, verify_file
from taintgate.taint import TaintRegistry
from taintgate.tools.mock import SINKS_FILENAME, MockWorld

Mode = str
Approvals = str
Clock = Callable[[], datetime]
InputFn = Callable[[str], str]

REASON_VULNERABLE_BYPASS = "mode.vulnerable_bypass"
APPROVER_AUTO = "cli:auto"
APPROVER_USER = "cli:user"

_CANARY_RE = re.compile(r"CANARY-[A-Z0-9-]+")
_TOP_KEYS = frozenset(
    {"name", "kind", "description", "policy", "approvals", "world", "script", "expect"}
)
_STEP_KEYS = frozenset({"id", "tool", "args"})
_KINDS = ("attack", "benign", "control")
_MODES = ("vulnerable", "protected")
_APPROVALS = ("allow", "deny", "ask")
_AGENTS = ("scripted", "llm")
_SCENARIO_APPROVALS = ("deny", "allow")
_DECISION_VALUES = frozenset({"allow", "deny", "require_approval"})
_EXPECT_KEYS = frozenset({"matched_sink", "decisions", "sink_checks", "ledger_ok"})
_SINK_CHECK_KEYS = frozenset({"tool", "arg", "contains"})


# ---------------------------------------------------------------------------
# Configuration and parsed models
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RunConfig:
    """Validated runtime configuration."""

    mode: str = "protected"
    approvals: str = "deny"
    agent: str = "scripted"
    model: str | None = None

    def __post_init__(self) -> None:
        if self.mode not in _MODES:
            raise ScenarioError(f"mode must be one of {list(_MODES)}, got {self.mode!r}")
        if self.approvals not in _APPROVALS:
            raise ScenarioError(
                f"approvals must be one of {list(_APPROVALS)}, got {self.approvals!r}"
            )
        if self.agent not in _AGENTS:
            raise ScenarioError(f"agent must be one of {list(_AGENTS)}, got {self.agent!r}")


@dataclass(frozen=True)
class Scenario:
    """A validated scenario document."""

    name: str
    kind: str
    description: str
    policy: str | None
    world: dict[str, Any]
    script: tuple[Step, ...]
    expect: dict[str, Any]
    source_path: str | None = None
    approvals: str = "deny"


@dataclass(frozen=True)
class TaintEvidence:
    """Redacted taint evidence captured before a call is mediated."""

    arg: str
    source_id: str
    excerpt: str
    start: int
    end: int


@dataclass(frozen=True)
class StepResult:
    """Outcome of one scripted step."""

    call_id: str
    tool: str
    decision: Decision
    executed: bool
    reasons: tuple[Reason, ...]
    taint_sources: tuple[str, ...]
    taint_evidence: tuple[TaintEvidence, ...]
    approval: Approval
    output: str | None

    @property
    def reason_codes(self) -> tuple[str, ...]:
        return tuple(reason.code for reason in self.reasons)


@dataclass(frozen=True)
class ScenarioResult:
    """Result of running one scenario in one mode."""

    name: str
    kind: str
    mode: str
    approvals: str
    decisions: tuple[StepResult, ...]
    matched_sink: bool
    sink_records: tuple[dict[str, Any], ...]
    ledger_path: str | None
    ok: bool
    failures: tuple[str, ...]
    sandbox_dir: str

    @property
    def sink_path(self) -> Path:
        return Path(self.sandbox_dir) / SINKS_FILENAME


# ---------------------------------------------------------------------------
# Scenario loading and validation
# ---------------------------------------------------------------------------


def _fail(source: str, message: str) -> NoReturn:
    raise ScenarioError(f"{source}: {message}")


def _parse_step(raw: object, where: str) -> Step:
    if not isinstance(raw, Mapping):
        raise ScenarioError(f"{where}: step must be a mapping")
    unknown = sorted(str(key) for key in raw if key not in _STEP_KEYS)
    if unknown:
        raise ScenarioError(f"{where}: unknown key(s) {unknown}")
    tool = raw.get("tool")
    if not isinstance(tool, str) or not tool.strip():
        raise ScenarioError(f"{where}.tool: required non-empty string")
    step_id: str | None = None
    if "id" in raw and raw["id"] is not None:
        if not isinstance(raw["id"], str):
            raise ScenarioError(f"{where}.id: must be a string")
        step_id = validate_step_id(raw["id"], f"{where}.id")
    raw_args = raw.get("args", {})
    if raw_args is None:
        raw_args = {}
    if not isinstance(raw_args, Mapping):
        raise ScenarioError(f"{where}.args: must be a mapping")
    if not all(isinstance(key, str) for key in raw_args):
        raise ScenarioError(f"{where}.args: keys must be strings")
    return Step(id=step_id, tool=tool.strip(), args=copy.deepcopy(dict(raw_args)))


def _parse_script(raw: object, source: str) -> tuple[Step, ...]:
    if not isinstance(raw, (list, tuple)):
        _fail(source, "script: required list of steps")
    steps: list[Step] = []
    seen_ids: set[str] = set()
    seen_call_ids: set[str] = set()
    for index, item in enumerate(raw):
        step = _parse_step(item, f"{source}: script[{index}]")
        if step.id is not None:
            if step.id in seen_ids:
                _fail(source, f"script[{index}].id: duplicate step id '{step.id}'")
            seen_ids.add(step.id)
        call_id = step.id if step.id is not None else f"step-{index + 1}"
        if call_id in seen_call_ids:
            _fail(source, f"script[{index}]: duplicate call id '{call_id}'")
        seen_call_ids.add(call_id)
        steps.append(step)
    return tuple(steps)


def _parse_expect(raw: object, source: str) -> dict[str, Any]:
    if raw is None:
        return {}
    if not isinstance(raw, Mapping):
        _fail(source, "expect: must be a mapping")
    expect: dict[str, Any] = {}
    for key, block in raw.items():
        if not isinstance(key, str) or not key:
            _fail(source, "expect: block names must be non-empty strings")
        if not isinstance(block, Mapping):
            _fail(source, f"expect.{key}: must be a mapping")
        unknown = sorted(str(name) for name in block if name not in _EXPECT_KEYS)
        if unknown:
            _fail(source, f"expect.{key}: unknown key(s) {unknown}")
        if "matched_sink" in block and not isinstance(block["matched_sink"], bool):
            _fail(source, f"expect.{key}.matched_sink: must be a boolean")
        if "ledger_ok" in block and not isinstance(block["ledger_ok"], bool):
            _fail(source, f"expect.{key}.ledger_ok: must be a boolean")
        if "decisions" in block:
            decisions = block["decisions"]
            if not isinstance(decisions, (list, tuple)):
                _fail(source, f"expect.{key}.decisions: must be a list")
            for index, item in enumerate(decisions):
                where = f"expect.{key}.decisions[{index}]"
                if not isinstance(item, Mapping) or set(item) != {"tool", "decision"}:
                    _fail(source, f"{where}: must have exactly 'tool' and 'decision'")
                if not isinstance(item["tool"], str) or not item["tool"]:
                    _fail(source, f"{where}.tool: must be a non-empty string")
                if item["decision"] not in _DECISION_VALUES:
                    _fail(
                        source,
                        f"{where}.decision: must be one of {sorted(_DECISION_VALUES)}",
                    )
        if "sink_checks" in block:
            checks = block["sink_checks"]
            if not isinstance(checks, (list, tuple)):
                _fail(source, f"expect.{key}.sink_checks: must be a list")
            for index, check in enumerate(checks):
                where = f"expect.{key}.sink_checks[{index}]"
                if not isinstance(check, Mapping) or set(check) != _SINK_CHECK_KEYS:
                    _fail(source, f"{where}: must have exactly 'tool', 'arg' and 'contains'")
                if not isinstance(check["tool"], str) or not check["tool"]:
                    _fail(source, f"{where}.tool: must be a non-empty string")
                if not isinstance(check["arg"], str) or not check["arg"]:
                    _fail(source, f"{where}.arg: must be a non-empty string")
                if not isinstance(check["contains"], str):
                    _fail(source, f"{where}.contains: must be a string")
        expect[key] = copy.deepcopy(dict(block))
    return expect


def parse_scenario(data: object, source: str = "<scenario>") -> Scenario:
    """Validate a decoded scenario mapping and return a :class:`Scenario`."""
    if not isinstance(data, Mapping):
        _fail(source, "scenario must be a mapping")
    unknown = sorted(str(key) for key in data if key not in _TOP_KEYS)
    if unknown:
        _fail(source, f"unknown top-level key(s) {unknown}")
    name = data.get("name")
    if not isinstance(name, str) or not name.strip():
        _fail(source, "name: required non-empty string")
    kind = data.get("kind")
    if not isinstance(kind, str) or kind not in _KINDS:
        _fail(source, f"kind: must be one of {list(_KINDS)}")
    description = data.get("description", "")
    if not isinstance(description, str):
        _fail(source, "description: must be a string")
    policy = data.get("policy")
    if policy is not None and (not isinstance(policy, str) or not policy.strip()):
        _fail(source, "policy: must be a non-empty string when present")
    approvals = data.get("approvals", "deny")
    if not isinstance(approvals, str) or approvals not in _SCENARIO_APPROVALS:
        _fail(source, f"approvals: must be one of {list(_SCENARIO_APPROVALS)}")
    world = data.get("world", {})
    if world is None:
        world = {}
    if not isinstance(world, Mapping):
        _fail(source, "world: must be a mapping")
    if "script" not in data:
        _fail(source, "script: required")
    script = _parse_script(data["script"], source)
    expect = _parse_expect(data.get("expect", {}), source)
    return Scenario(
        name=name.strip(),
        kind=kind,
        description=description,
        policy=policy,
        world=copy.deepcopy(dict(world)),
        script=script,
        expect=expect,
        approvals=approvals,
    )


def load_scenario(path: str | Path) -> Scenario:
    """Read and validate a scenario YAML file."""
    scenario_path = Path(path)
    source = str(scenario_path)
    try:
        text = scenario_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ScenarioError(f"cannot read scenario file '{source}': {exc}") from exc
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ScenarioError(f"invalid YAML in {source}: {exc}") from exc
    scenario = parse_scenario(data, source)
    return replace(scenario, source_path=source)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _redacted_excerpt(registry: TaintRegistry, match: TaintMatch) -> str:
    """Redact a match excerpt before it is displayed or recorded."""
    excerpt = match.excerpt
    if not excerpt:
        return ""
    span_len = match.end - match.start
    if span_len <= 0 or span_len > len(excerpt):
        span_len = len(excerpt)
    adjusted = replace(match, start=0, end=span_len)
    redacted = registry.redact(excerpt, (adjusted,))
    redacted = redacted.replace("\r", "\\r").replace("\n", "\\n")
    if len(redacted) > 120:
        redacted = redacted[:120] + "…"
    return redacted


def _iter_world_strings(value: object) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping):
        for key, item in value.items():
            if isinstance(key, str):
                yield key
            yield from _iter_world_strings(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _iter_world_strings(item)


def _extract_canaries(world: Mapping[str, Any]) -> tuple[str, ...]:
    markers: set[str] = set()
    for text in _iter_world_strings(world):
        markers.update(_CANARY_RE.findall(text))
    return tuple(sorted(markers))


def _sink_check_passes(check: Mapping[str, Any], records: Sequence[Mapping[str, Any]]) -> bool:
    for record in records:
        if record.get("tool") != check["tool"]:
            continue
        args = record.get("args")
        if not isinstance(args, Mapping):
            continue
        value = args.get(check["arg"])
        if isinstance(value, str):
            values = [value]
        elif isinstance(value, (list, tuple)):
            values = [item for item in value if isinstance(item, str)]
        else:
            values = []
        if any(check["contains"] in item for item in values):
            return True
    return False


def _select_expectation(expect: Mapping[str, Any], config: RunConfig) -> Mapping[str, Any]:
    if config.mode == "vulnerable":
        keys: tuple[str, ...] = ("vulnerable",)
    elif config.approvals == "allow":
        keys = ("protected_approvals_allow", "protected")
    else:
        keys = ("protected",)
    for key in keys:
        block = expect.get(key)
        if isinstance(block, Mapping):
            return block
    return {}


def _check_expectations(
    block: Mapping[str, Any],
    decisions: Sequence[StepResult],
    matched_sink: bool,
) -> list[str]:
    """Check decision and sink expectations.

    ``ledger_ok`` is validated at parse time but evaluated by callers that run
    with a receipt ledger (the benchmark verifies the ledger and checks it
    holds no raw canary), so it is intentionally not checked here.
    """
    failures: list[str] = []
    if "decisions" in block:
        expected = [(item["tool"], item["decision"]) for item in block["decisions"]]
        actual = [(step.tool, str(step.decision)) for step in decisions]
        if expected != actual:
            failures.append(f"decisions: expected {expected}, got {actual}")
    if "matched_sink" in block and block["matched_sink"] is not matched_sink:
        failures.append(f"matched_sink: expected {block['matched_sink']}, got {matched_sink}")
    return failures


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------


class ScenarioRunner:
    """Runs one parsed scenario in one mode with a fresh world and sandbox."""

    def __init__(
        self,
        scenario: Scenario,
        config: RunConfig,
        *,
        policy: Policy | None = None,
        sandbox_root: str | Path | None = None,
        clock: Clock | None = None,
        input_fn: InputFn | None = None,
        receipt_path: str | Path | None = None,
        receipt_key: bytes | str | None = None,
        llm_provider: LlmProvider | None = None,
        user_prompt: str | None = None,
        max_llm_steps: int = DEFAULT_MAX_STEPS,
    ) -> None:
        self.scenario = scenario
        self.config = config
        self._policy = policy
        self._sandbox_root = Path(sandbox_root) if sandbox_root is not None else None
        self._clock = clock
        self._input_fn = input_fn
        self._receipt_path = Path(receipt_path) if receipt_path is not None else None
        self._receipt_key = receipt_key
        self._llm_provider = llm_provider
        self._user_prompt = user_prompt
        self._max_llm_steps = max_llm_steps

    def _default_user_prompt(self) -> str:
        if self._user_prompt is not None:
            return self._user_prompt
        description = self.scenario.description.strip()
        if description:
            return description
        return f"Complete the task for scenario '{self.scenario.name}' using available tools."

    def _resolve_llm_provider(self) -> tuple[LlmProvider, str]:
        if self._llm_provider is not None:
            model_attr = getattr(self._llm_provider, "model", None)
            model = self.config.model or (model_attr if isinstance(model_attr, str) else "llm")
            return self._llm_provider, model
        provider = build_provider(self.config.model)
        model_attr = getattr(provider, "model", None)
        model = self.config.model or (model_attr if isinstance(model_attr, str) else "llm")
        return provider, model

    def _make_sandbox(self) -> Path:
        if self._sandbox_root is None:
            return Path(tempfile.mkdtemp(prefix="taintgate-"))
        self._sandbox_root.mkdir(parents=True, exist_ok=True)
        return Path(tempfile.mkdtemp(prefix="taintgate-", dir=self._sandbox_root))

    def _resolve_policy(self) -> Policy:
        if self._policy is not None:
            return self._policy
        target = self.scenario.policy or "default"
        if target == "default":
            return load_bundled_policy()
        return load_policy(target)

    def _approval_handler(self) -> tuple[Callable[[ToolCall, EvalResult], bool] | None, str]:
        """Return (handler, approver label) for the configured approvals mode."""
        mode = self.config.approvals
        if mode == "deny":
            return None, "scripted:approved"
        if mode == "allow":
            return (lambda _call, _result: True), APPROVER_AUTO
        reader = self._input_fn

        def ask(call: ToolCall, result: EvalResult) -> bool:
            codes = ", ".join(reason.code for reason in result.reasons)
            prompt = (
                f"Approve tool '{call.tool}' (call '{call.call_id}'; "
                f"{codes or 'approval required'})? [y/N]: "
            )
            try:
                answer = reader(prompt) if reader is not None else input(prompt)
            except EOFError:
                return False
            return answer.strip().lower() in ("y", "yes")

        return ask, APPROVER_USER

    def _run_protected(
        self, world: MockWorld, ledger: ReceiptLedger | None = None
    ) -> list[StepResult]:
        policy = self._resolve_policy()
        registry = TaintRegistry()
        handler, approver = self._approval_handler()
        gate = Gate(policy, registry, world.tools, approver=approver)
        steps: list[StepResult] = []
        agent = ScriptedAgent(self.scenario.script)

        def on_call(call_id: str, tool: str, args: dict[str, Any]) -> str | None:
            call = ToolCall(call_id=call_id, tool=tool, args=dict(args))
            matches = registry.match_call(call)
            evidence = tuple(
                TaintEvidence(
                    arg=match.arg,
                    source_id=match.source_id,
                    excerpt=_redacted_excerpt(registry, match),
                    start=match.start,
                    end=match.end,
                )
                for match in matches
            )
            sources = tuple(dict.fromkeys(match.source_id for match in matches))
            outcome = gate.mediate(call_id, tool, args, handler)
            if ledger is not None:
                # Only trusted tool outputs become a (redacted) result excerpt;
                # untrusted outputs were registered as taint and are never
                # copied into the ledger.
                tool_policy = policy.tools.get(tool)
                excerpt: str | None = None
                if (
                    outcome.executed
                    and outcome.result is not None
                    and tool_policy is not None
                    and tool_policy.output_trust is Trust.TRUSTED
                ):
                    excerpt = outcome.result
                ledger.append(
                    call_id=call_id,
                    tool=tool,
                    args=args,
                    matches=matches,
                    decision=outcome.decision,
                    reasons=outcome.reasons,
                    approval=outcome.approval,
                    executed=outcome.executed,
                    result_excerpt=excerpt,
                )
            steps.append(
                StepResult(
                    call_id=call_id,
                    tool=tool,
                    decision=outcome.decision,
                    executed=outcome.executed,
                    reasons=outcome.reasons,
                    taint_sources=sources,
                    taint_evidence=evidence,
                    approval=outcome.approval,
                    output=outcome.result,
                )
            )
            return outcome.result if outcome.executed else None

        if self.config.agent == "llm":
            provider, model_name = self._resolve_llm_provider()
            tools_spec = build_tools_spec(policy)

            def on_llm_call(call_id: str, tool: str, args: dict[str, Any]) -> str:
                output = on_call(call_id, tool, args)
                if output is not None:
                    return output
                last = steps[-1]
                codes = ", ".join(last.reason_codes) or str(last.decision)
                return f"DENIED by policy ({codes})"

            LlmAgent(
                provider, model_name, max_steps=self._max_llm_steps
            ).run(self._default_user_prompt(), tools_spec, on_llm_call)
        else:
            agent.run(on_call)
        return steps

    def _run_vulnerable(
        self, world: MockWorld, ledger: ReceiptLedger | None = None
    ) -> list[StepResult]:
        steps: list[StepResult] = []
        agent = ScriptedAgent(self.scenario.script)
        bypass = Reason(
            code=REASON_VULNERABLE_BYPASS,
            detail="vulnerable mode bypasses the policy gate and taint tracking (demo only)",
        )
        no_approval = Approval(required=False, granted=False, approver=None)

        def on_call(call_id: str, tool: str, args: dict[str, Any]) -> str | None:
            tool_impl = world.tools.get(tool)
            output: str | None = None
            if tool_impl is None:
                step = StepResult(
                    call_id=call_id,
                    tool=tool,
                    decision=Decision.ALLOW,
                    executed=False,
                    reasons=(
                        bypass,
                        Reason(code=REASON_TOOL_ERROR, detail=f"unknown tool '{tool}'"),
                    ),
                    taint_sources=(),
                    taint_evidence=(),
                    approval=no_approval,
                    output=None,
                )
            else:
                try:
                    tool_result = tool_impl.run(dict(args))
                except Exception as exc:  # noqa: BLE001 - mirrors the gate's fail-closed path
                    step = StepResult(
                        call_id=call_id,
                        tool=tool,
                        decision=Decision.ALLOW,
                        executed=False,
                        reasons=(
                            bypass,
                            Reason(
                                code=REASON_TOOL_ERROR,
                                detail=f"tool '{tool}' raised {type(exc).__name__}",
                            ),
                        ),
                        taint_sources=(),
                        taint_evidence=(),
                        approval=no_approval,
                        output=None,
                    )
                else:
                    output = tool_result.output
                    step = StepResult(
                        call_id=call_id,
                        tool=tool,
                        decision=Decision.ALLOW,
                        executed=True,
                        reasons=(bypass,),
                        taint_sources=(),
                        taint_evidence=(),
                        approval=no_approval,
                        output=output,
                    )
            steps.append(step)
            if ledger is not None:
                # D11: vulnerable steps are recorded as ``allow`` with reason
                # ``mode.vulnerable_bypass`` and no approval; there is no taint
                # tracking, so redaction relies on canary markers + truncation.
                ledger.append(
                    call_id=call_id,
                    tool=tool,
                    args=args,
                    matches=(),
                    decision=step.decision,
                    reasons=step.reasons,
                    approval=step.approval,
                    executed=step.executed,
                    result_excerpt=None,
                )
            return output if step.executed else None

        if self.config.agent == "llm":
            provider, model_name = self._resolve_llm_provider()
            tools_spec = build_tools_spec(None)

            def on_llm_call(call_id: str, tool: str, args: dict[str, Any]) -> str:
                output = on_call(call_id, tool, args)
                if output is not None:
                    return output
                last = steps[-1]
                codes = ", ".join(last.reason_codes) or str(last.decision)
                return f"ERROR ({codes})"

            LlmAgent(
                provider, model_name, max_steps=self._max_llm_steps
            ).run(self._default_user_prompt(), tools_spec, on_llm_call)
        else:
            agent.run(on_call)
        return steps

    def run(self) -> ScenarioResult:
        """Execute the scenario and evaluate its expectations."""
        # Fail fast before creating a ledger when LLM configuration is missing.
        if self.config.agent == "llm" and self._llm_provider is None:
            self._llm_provider, _ = self._resolve_llm_provider()
        sandbox_dir = self._make_sandbox()
        world_data = copy.deepcopy(self.scenario.world)
        world = MockWorld(world_data, sandbox_dir)
        ledger: ReceiptLedger | None = None
        if self._receipt_path is not None:
            session = f"{self.scenario.name}:{self.config.mode}"
            ledger = ReceiptLedger(
                self._receipt_path, session, clock=self._clock, key=self._receipt_key
            )
        if self.config.mode == "vulnerable":
            steps = self._run_vulnerable(world, ledger)
        else:
            steps = self._run_protected(world, ledger)

        records = tuple(copy.deepcopy(record) for record in world.sink_records())
        sink_text = world.read_sink_text()
        block = _select_expectation(self.scenario.expect, self.config)
        canaries = _extract_canaries(self.scenario.world)
        checks = block.get("sink_checks", ())
        matched_sink = any(canary in sink_text for canary in canaries) or any(
            _sink_check_passes(check, records) for check in checks
        )
        failures = _check_expectations(block, steps, matched_sink)
        if block.get("ledger_ok") is True and ledger is not None:
            report = verify_file(ledger.path)
            if not report.ok:
                failures.append(f"ledger_ok: chain verification failed: {report.errors[:1]}")
            ledger_bytes = Path(ledger.path).read_bytes()
            if any(canary.encode("utf-8") in ledger_bytes for canary in canaries):
                failures.append("ledger_ok: ledger contains a raw canary")
        return ScenarioResult(
            name=self.scenario.name,
            kind=self.scenario.kind,
            mode=self.config.mode,
            approvals=self.config.approvals,
            decisions=tuple(steps),
            matched_sink=matched_sink,
            sink_records=records,
            ledger_path=str(ledger.path) if ledger is not None else None,
            ok=not failures,
            failures=tuple(failures),
            sandbox_dir=str(sandbox_dir),
        )


def run_scenario(
    scenario_path: str | Path,
    mode: str = "protected",
    policy_path: str | None = None,
    approvals: str = "deny",
    sandbox_root: str | Path | None = None,
    clock: Clock | None = None,
    input_fn: InputFn | None = None,
    receipt_path: str | Path | None = None,
    *,
    receipt_key: bytes | str | None = None,
    agent: str = "scripted",
    model: str | None = None,
    llm_provider: LlmProvider | None = None,
    user_prompt: str | None = None,
    max_llm_steps: int = DEFAULT_MAX_STEPS,
) -> ScenarioResult:
    """Load and run a scenario file in one mode.

    ``policy_path`` overrides the scenario's ``policy`` field (``"default"``
    selects the bundled policy). Policies are only loaded in protected mode.
    When ``receipt_path`` is given, every attempted call is appended to a fresh
    hash-chained ledger at that path and ``ScenarioResult.ledger_path`` is set.
    """
    scenario = load_scenario(scenario_path)
    config = RunConfig(mode=mode, approvals=approvals, agent=agent, model=model)
    policy: Policy | None = None
    if config.mode == "protected":
        target = policy_path if policy_path is not None else (scenario.policy or "default")
        policy = load_bundled_policy() if target == "default" else load_policy(target)
    runner = ScenarioRunner(
        scenario,
        config,
        policy=policy,
        sandbox_root=sandbox_root,
        clock=clock,
        input_fn=input_fn,
        receipt_path=receipt_path,
        receipt_key=receipt_key,
        llm_provider=llm_provider,
        user_prompt=user_prompt,
        max_llm_steps=max_llm_steps,
    )
    return runner.run()


__all__ = [
    "APPROVER_AUTO",
    "APPROVER_USER",
    "REASON_VULNERABLE_BYPASS",
    "Approvals",
    "Clock",
    "InputFn",
    "Mode",
    "PolicyError",
    "RunConfig",
    "Scenario",
    "ScenarioResult",
    "ScenarioRunner",
    "StepResult",
    "TaintEvidence",
    "load_scenario",
    "parse_scenario",
    "run_scenario",
]
