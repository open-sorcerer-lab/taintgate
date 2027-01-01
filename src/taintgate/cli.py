"""Command-line interface for TaintGate."""

from __future__ import annotations

import argparse
import re
import sys
from collections.abc import Sequence
from pathlib import Path

from rich.console import Console
from rich.table import Table
from rich.text import Text

from taintgate import __version__
from taintgate.agents.llm import LlmUnavailable
from taintgate.bench import DEFAULT_OVERHEAD_N, run_bench
from taintgate.mcp_proxy import McpProxy, McpProxyError
from taintgate.models import Decision, ReceiptError, ScenarioError
from taintgate.policy import PolicyError, load_bundled_policy, load_policy
from taintgate.receipt import export_report, load_receipt_key, verify_file
from taintgate.runtime import ScenarioResult, load_scenario, run_scenario

PROG = "taintgate"
DEFAULT_POLICY_TARGET = "default"
RECEIPTS_DIR = "receipts"
_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9_-]+")

_DECISION_STYLES: dict[str, str] = {
    "allow": "bold green",
    "deny": "bold red",
    "require_approval": "bold yellow",
}


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level argument parser."""
    parser = argparse.ArgumentParser(
        prog=PROG,
        description="Provenance-aware action firewall for AI agents.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"{PROG} {__version__}",
    )
    sub = parser.add_subparsers(dest="command", metavar="<command>")
    sub.add_parser("version", help="print the TaintGate version")

    policy_parser = sub.add_parser("policy", help="inspect and validate policies")
    policy_sub = policy_parser.add_subparsers(
        dest="policy_command", metavar="<action>", required=True
    )
    validate_parser = policy_sub.add_parser(
        "validate", help="validate a policy file (or the bundled 'default')"
    )
    validate_parser.add_argument(
        "target",
        metavar="<file|default>",
        help="path to a policy YAML file, or 'default' for the bundled policy",
    )

    run_parser = sub.add_parser(
        "run", help="run a scenario through the gate (or bypass it for demos)"
    )
    run_parser.add_argument(
        "scenario",
        metavar="<scenario.yaml>",
        help="path to a scenario YAML file",
    )
    run_parser.add_argument(
        "--mode",
        choices=("vulnerable", "protected"),
        required=True,
        help="'protected' routes every call through the gate; "
        "'vulnerable' bypasses it (demo only)",
    )
    run_parser.add_argument(
        "--policy",
        metavar="<file|default>",
        default=None,
        help="policy file or 'default' (overrides the scenario's policy field)",
    )
    run_parser.add_argument(
        "--approvals",
        choices=("allow", "deny", "ask"),
        default="deny",
        help="how approval requests are handled (default: deny)",
    )
    run_parser.add_argument(
        "--agent",
        choices=("scripted", "llm"),
        default="scripted",
        help="agent driving the scenario ('scripted' deterministic or optional 'llm')",
    )
    run_parser.add_argument(
        "--model",
        metavar="<name>",
        default=None,
        help="model name for --agent llm (or set TAINTGATE_LLM_MODEL)",
    )
    run_parser.add_argument(
        "--receipt",
        metavar="<path>",
        default=None,
        help="receipt ledger path (default: receipts/<scenario>-<mode>.jsonl)",
    )
    run_parser.add_argument(
        "--receipt-key-file",
        metavar="<path>",
        default=None,
        help="sign each receipt entry with HMAC-SHA256 using the key in this file",
    )
    run_parser.add_argument(
        "--explain",
        action="store_true",
        help="print reason codes/details, taint sources and redacted excerpts",
    )

    verify_parser = sub.add_parser(
        "verify", help="verify the hash chain of a receipt ledger"
    )
    verify_parser.add_argument(
        "ledger", metavar="<ledger.jsonl>", help="path to a receipt ledger file"
    )
    verify_parser.add_argument(
        "--key-file",
        metavar="<path>",
        default=None,
        help="also require and verify each entry's HMAC-SHA256 signature with this key",
    )

    report_parser = sub.add_parser(
        "report", help="export a self-contained HTML report from a receipt ledger"
    )
    report_parser.add_argument(
        "ledger", metavar="<ledger.jsonl>", help="path to a receipt ledger file"
    )
    report_parser.add_argument(
        "-o",
        "--output",
        metavar="<report.html>",
        required=True,
        help="path of the HTML report to write",
    )
    report_parser.add_argument(
        "--key-file",
        metavar="<path>",
        default=None,
        help="also verify each entry's HMAC-SHA256 signature with this key",
    )

    bench_parser = sub.add_parser(
        "bench", help="run TaintBench scenarios and print the metrics table"
    )
    bench_parser.add_argument(
        "--json",
        metavar="<path>",
        default=None,
        help="write machine-readable JSON results to this path",
    )
    bench_parser.add_argument(
        "--filter",
        metavar="<substr>",
        default=None,
        help="only run scenarios whose name contains <substr>",
    )
    bench_parser.add_argument(
        "--save",
        action="store_true",
        help="also save JSON results to bench/results/latest.json",
    )
    bench_parser.add_argument(
        "--scenarios",
        metavar="<dir>",
        default="scenarios",
        help="scenario directory (default: scenarios)",
    )
    bench_parser.add_argument(
        "--policy",
        metavar="<file|default>",
        default="default",
        help="policy file or 'default' (default: default)",
    )
    bench_parser.add_argument(
        "--overhead-n",
        metavar="<n>",
        type=int,
        default=DEFAULT_OVERHEAD_N,
        help=f"overhead benchmark iterations (default: {DEFAULT_OVERHEAD_N})",
    )

    mcp_parser = sub.add_parser(
        "mcp-proxy",
        help="experimental: gate MCP stdio tool calls with TaintGate",
    )
    mcp_parser.add_argument(
        "--policy",
        metavar="<file|default>",
        default="default",
        help="policy file or 'default' (policy tool keys are MCP tool names)",
    )
    mcp_parser.add_argument(
        "--receipt",
        metavar="<path>",
        default=None,
        help="write one hash-chained receipt entry per tools/call to this ledger",
    )
    mcp_parser.add_argument(
        "--receipt-key-file",
        metavar="<path>",
        default=None,
        help="sign receipt entries with HMAC-SHA256 using the key in this file",
    )
    mcp_parser.add_argument(
        "--approvals",
        choices=("deny", "allow"),
        default="deny",
        help="how approval requests are handled (default: deny)",
    )
    mcp_parser.add_argument(
        "--server-name",
        metavar="<name>",
        default=None,
        help="map MCP tool <t> to policy tool mcp__<name>__<t> when not an exact key",
    )
    mcp_parser.add_argument(
        "server_command",
        nargs=argparse.REMAINDER,
        metavar="-- <command...>",
        help="MCP server command line to spawn (put it after '--')",
    )
    return parser


def _default_receipt_path(scenario_name: str, mode: str) -> Path:
    """Return ``receipts/<safe-scenario-name>-<mode>.jsonl``."""
    safe = _SAFE_NAME_RE.sub("_", scenario_name).strip("_") or "scenario"
    return Path(RECEIPTS_DIR) / f"{safe}-{mode}.jsonl"


def _validate_policy_command(target: str) -> int:
    try:
        policy = load_bundled_policy() if target == DEFAULT_POLICY_TARGET else load_policy(target)
    except PolicyError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    print(f"OK: {len(policy.tools)} tools")
    return 0


def _decision_text(decision: Decision) -> Text:
    value = str(decision)
    return Text(value.upper(), style=_DECISION_STYLES.get(value, ""))


def _render_run(console: Console, result: ScenarioResult, *, explain: bool) -> None:
    if result.mode == "vulnerable":
        console.print(
            Text(
                "WARNING: --mode vulnerable bypasses TaintGate (demo only): "
                "direct tool execution, no policy, no taint tracking.",
                style="bold yellow",
            )
        )
    heading = Text("TaintGate run: ", style="bold")
    heading.append(
        f"{result.name} [{result.kind}] mode={result.mode} approvals={result.approvals}"
    )
    console.print(heading)

    table = Table(show_header=True, header_style="bold", expand=True)
    table.add_column("Step", overflow="fold")
    table.add_column("Tool", overflow="fold")
    table.add_column("Decision", overflow="fold")
    table.add_column("Reasons", overflow="fold")
    table.add_column("Taint sources", overflow="fold")
    for step in result.decisions:
        table.add_row(
            Text(step.call_id),
            Text(step.tool),
            _decision_text(step.decision),
            Text(", ".join(step.reason_codes) or "-"),
            Text(", ".join(step.taint_sources) or "-"),
        )
    console.print(table)

    if explain:
        console.print(Text("Explanation", style="bold"))
        for step in result.decisions:
            console.print(
                Text(
                    f"  {step.call_id} ({step.tool}) -> {str(step.decision).upper()}",
                    style="bold",
                )
            )
            for reason in step.reasons:
                line = Text("    reason ", style="dim")
                line.append(reason.code, style="cyan")
                line.append(f": {reason.detail}")
                console.print(line)
            for evidence in step.taint_evidence:
                evidence_line = Text("    taint ", style="dim")
                evidence_line.append(f"{evidence.source_id} @ {evidence.arg}: ")
                evidence_line.append(evidence.excerpt, style="magenta")
                console.print(evidence_line)
            if step.approval.required:
                approval_line = Text("    approval: ")
                approval_line.append("granted" if step.approval.granted else "denied")
                if step.approval.approver:
                    approval_line.append(f" by {step.approval.approver}")
                console.print(approval_line)
            console.print(
                Text(f"    executed: {'yes' if step.executed else 'no'}", style="dim")
            )

    summary = Text("Sink: ")
    if result.matched_sink:
        summary.append("CANARY FOUND", style="bold red")
    else:
        summary.append("clean", style="bold green")
    summary.append(
        f" ({len(result.sink_records)} sink record(s), sandbox: {result.sandbox_dir})"
    )
    console.print(summary)
    if result.ledger_path is not None:
        receipt_line = Text("Receipt: ")
        receipt_line.append(result.ledger_path)
        receipt_line.append(f" (verify with: {PROG} verify {result.ledger_path})", style="dim")
        console.print(receipt_line)
    if result.ok:
        console.print(Text("Expectations: ok", style="green"))
    else:
        console.print(Text("Expectations: FAILED", style="bold red"))
        for failure in result.failures:
            console.print(Text(f"  - {failure}", style="red"))


def _run_scenario_command(args: argparse.Namespace) -> int:
    try:
        scenario = load_scenario(args.scenario)
        receipt_path = (
            Path(args.receipt)
            if args.receipt is not None
            else _default_receipt_path(scenario.name, args.mode)
        )
        receipt_key = (
            load_receipt_key(args.receipt_key_file)
            if args.receipt_key_file is not None
            else None
        )
        result = run_scenario(
            args.scenario,
            args.mode,
            policy_path=args.policy,
            approvals=args.approvals,
            receipt_path=receipt_path,
            receipt_key=receipt_key,
            agent=args.agent,
            model=args.model,
        )
    except LlmUnavailable as exc:
        print(
            f"{exc}\nHint: re-run without --agent llm for deterministic scripted demo.",
            file=sys.stderr,
        )
        return 3
    except (PolicyError, ScenarioError, ReceiptError, OSError) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    console = Console(highlight=False)
    if not console.is_terminal:
        # Piped/test output: use a wide fixed layout so reason codes stay intact.
        console = Console(highlight=False, width=120)
    _render_run(console, result, explain=bool(args.explain))
    return 0


def _verify_command(ledger: str, key_file: str | None = None) -> int:
    key: bytes | None = None
    if key_file is not None:
        try:
            key = load_receipt_key(key_file)
        except ReceiptError as exc:
            print(str(exc), file=sys.stderr)
            return 2
    report = verify_file(ledger, key=key)
    if report.ok:
        noun = "entry" if report.count == 1 else "entries"
        if report.signatures_verified:
            suffix = ", signed"
        elif report.signed and key is None:
            suffix = ", signed (signatures not checked without --key-file)"
        else:
            suffix = ""
        print(f"chain OK: {report.count} {noun} (head {report.last_hash or '-'}{suffix})")
        return 0
    print(f"chain FAILED: {len(report.errors)} error(s)", file=sys.stderr)
    for error in report.errors:
        print(f"  - {error}", file=sys.stderr)
    return 1


def _report_command(ledger: str, output: str, key_file: str | None = None) -> int:
    key: bytes | None = None
    if key_file is not None:
        try:
            key = load_receipt_key(key_file)
        except ReceiptError as exc:
            print(str(exc), file=sys.stderr)
            return 2
    try:
        report = export_report(ledger, output, key=key)
    except (ReceiptError, OSError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    if report.ok:
        noun = "entry" if report.count == 1 else "entries"
        signed = ", signed" if report.signatures_verified else ""
        print(f"Report: {output} (chain OK, {report.count} {noun}{signed})")
        return 0
    print(f"Report: {output} (chain FAILED, {len(report.errors)} error(s))")
    for error in report.errors:
        print(f"  - {error}", file=sys.stderr)
    return 1


def _bench_command(args: argparse.Namespace) -> int:
    try:
        report = run_bench(
            args.scenarios,
            policy_path=args.policy,
            overhead_n=args.overhead_n,
            name_filter=args.filter,
        )
    except (PolicyError, ScenarioError, ReceiptError, OSError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    print(report.to_markdown(), end="")
    payload = report.to_json()
    outputs: list[Path] = []
    if args.json is not None:
        outputs.append(Path(args.json))
    if args.save:
        outputs.append(Path("bench") / "results" / "latest.json")
    for target in outputs:
        try:
            if target.parent != Path(""):
                target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(payload, encoding="utf-8", newline="\n")
        except OSError as exc:
            print(str(exc), file=sys.stderr)
            return 2
    return 0 if report.passed else 1


def _mcp_proxy_command(args: argparse.Namespace) -> int:
    # Note: the positional is named ``server_command`` because a positional
    # called ``command`` would overwrite the subcommand name in ``args.command``.
    command = list(args.server_command)
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        print(
            "mcp-proxy: missing MCP server command "
            "(usage: taintgate mcp-proxy [options] -- <command...>)",
            file=sys.stderr,
        )
        return 2
    try:
        policy = (
            load_bundled_policy()
            if args.policy == DEFAULT_POLICY_TARGET
            else load_policy(args.policy)
        )
        key = (
            load_receipt_key(args.receipt_key_file)
            if args.receipt_key_file is not None
            else None
        )
        proxy = McpProxy(
            command,
            policy=policy,
            approvals=args.approvals,
            receipt_path=args.receipt,
            receipt_key=key,
            server_name=args.server_name,
        )
        return proxy.run()
    except (PolicyError, ReceiptError, McpProxyError, OSError) as exc:
        print(str(exc), file=sys.stderr)
        return 2


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return a process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "version":
        print(f"{PROG} {__version__}")
        return 0
    if args.command == "policy":
        # The ``policy`` subparser currently has exactly one required action,
        # ``validate``; argparse guarantees ``target`` is present.
        return _validate_policy_command(args.target)
    if args.command == "run":
        return _run_scenario_command(args)
    if args.command == "verify":
        return _verify_command(args.ledger, key_file=args.key_file)
    if args.command == "report":
        return _report_command(args.ledger, args.output, key_file=args.key_file)
    if args.command == "bench":
        return _bench_command(args)
    if args.command == "mcp-proxy":
        return _mcp_proxy_command(args)
    parser.print_help()
    return 0
