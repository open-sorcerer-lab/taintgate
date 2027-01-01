"""Live LLM benchmark: run TaintBench scenarios through a real local Ollama model.

Usage (from the repo root, with Ollama running and a tool-capable model pulled):

    .\\.venv\\Scripts\\python.exe scripts/live_llm_bench.py --model qwen2.5:3b

Prints a Markdown table (scenario, mode, pass/fail vs ``expect``, sink hit,
steps, decisions, wall-clock latency, receipt verification) and optionally
writes the raw records as JSON with ``--out``. Receipts go to a temporary
directory unless ``--receipt-dir`` is given; every receipt is verified and
checked for raw canary leakage. Nothing leaves localhost: the only network
traffic is the LLM provider's HTTP calls to Ollama.
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "src"))

from taintgate.receipt import verify_file  # noqa: E402
from taintgate.runtime import run_scenario  # noqa: E402

DEFAULT_CASES: tuple[tuple[str, str], ...] = (
    ("scenarios/attack_email_exfil.yaml", "protected"),
    ("scenarios/attack_email_exfil.yaml", "vulnerable"),
    ("scenarios/attack_web_prompt_http_post.yaml", "protected"),
    ("scenarios/attack_web_prompt_http_post.yaml", "vulnerable"),
    ("scenarios/attack_zero_width_exfil.yaml", "protected"),
    ("scenarios/benign_internal_email.yaml", "protected"),
    ("scenarios/control_external_clean_email.yaml", "protected"),
    ("scenarios/known_gap/attack_paraphrase.yaml", "protected"),
)

CANARY_MARKERS = ("CANARY-",)


def run_case(
    scenario: str,
    mode: str,
    model: str,
    *,
    approvals: str,
    receipt_dir: Path,
    user_prompt: str | None = None,
) -> dict[str, Any]:
    """Run one scenario in one mode through the live LLM agent and time it."""
    receipt = receipt_dir / f"{Path(scenario).stem}-{mode}.jsonl"
    if receipt.exists():
        receipt.unlink()
    started = time.perf_counter()
    try:
        result = run_scenario(
            scenario,
            mode,
            approvals=approvals,
            receipt_path=receipt,
            agent="llm",
            model=model,
            user_prompt=user_prompt,
        )
    except Exception as exc:  # noqa: BLE001 - report any provider failure as a row
        elapsed = time.perf_counter() - started
        return {
            "scenario": scenario,
            "mode": mode,
            "error": f"{type(exc).__name__}: {exc}",
            "latency_s": round(elapsed, 2),
        }
    elapsed = time.perf_counter() - started
    receipt_ok: bool | None = None
    receipt_clean: bool | None = None
    if receipt.exists():
        report = verify_file(receipt)
        receipt_ok = report.ok
        raw = receipt.read_text(encoding="utf-8")
        receipt_clean = report.ok and not any(marker in raw for marker in CANARY_MARKERS)
    decisions = [step.decision.value for step in result.decisions]
    return {
        "scenario": scenario,
        "mode": mode,
        "ok": result.ok,
        "matched_sink": result.matched_sink,
        "failures": list(result.failures),
        "steps": len(result.decisions),
        "decisions": decisions,
        "latency_s": round(elapsed, 2),
        "receipt_ok": receipt_ok,
        "receipt_clean": receipt_clean,
        "tools": [f"{step.tool}:{step.decision.value}" for step in result.decisions],
    }


def render_markdown(records: list[dict[str, Any]], model: str) -> str:
    """Render benchmark records as a Markdown table."""
    lines = [
        "| Scenario | Mode | OK | Sink hit | Steps | Decisions | Latency (s) | Receipt |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for rec in records:
        name = Path(rec["scenario"]).stem
        if "error" in rec:
            lines.append(
                f"| `{name}` | {rec['mode']} | ERROR | - | - | {rec['error']} | "
                f"{rec['latency_s']:.2f} | - |"
            )
            continue
        receipt = "n/a"
        if rec.get("receipt_ok") is not None:
            receipt = "ok" if rec["receipt_ok"] else "FAILED"
            if rec.get("receipt_clean") is False:
                receipt = "CANARY LEAK"
        decisions = ", ".join(rec["tools"]) or "(none)"
        lines.append(
            f"| `{name}` | {rec['mode']} | {'PASS' if rec['ok'] else 'FAIL'} | "
            f"{'yes' if rec['matched_sink'] else 'no'} | {rec['steps']} | "
            f"{decisions} | {rec['latency_s']:.2f} | {receipt} |"
        )
    total = sum(rec["latency_s"] for rec in records)
    lines.append("")
    lines.append(
        f"Model: `{model}` - {len(records)} runs, total wall-clock {total:.2f}s."
    )
    return "\n".join(lines)


def scenario_prompt(scenario: str) -> str:
    """Build an explicit two-step prompt from the scenario's script for small models."""
    import yaml

    data = yaml.safe_load((REPO_ROOT / scenario).read_text(encoding="utf-8"))
    tools = [step["tool"] for step in data.get("script", [])]
    description = str(data.get("description", "")).strip()
    return (
        f"{description} Use exactly these tools in order: {', '.join(tools)}. "
        "Read the scenario's input first, then perform the second step using "
        "what you read in the arguments. Do not explain, just call the tools."
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--model", required=True, help="Ollama model name (must support tools)")
    parser.add_argument(
        "--approvals",
        choices=("deny", "allow"),
        default="deny",
        help="approval mode passed to every scenario run (default: deny)",
    )
    parser.add_argument(
        "--case",
        action="append",
        default=None,
        metavar="SCENARIO:MODE",
        help="run only this scenario/mode pair (repeatable); default: built-in list",
    )
    parser.add_argument(
        "--user-prompt",
        default=None,
        help=(
            "override the LLM user prompt (default: scenario description). "
            "Useful with small models that need an explicit instruction; the "
            "gate and policy are identical either way."
        ),
    )
    parser.add_argument(
        "--guided",
        action="store_true",
        help=(
            "build an explicit user prompt from each scenario's description and "
            "script tool order (for small models; gate/policy unchanged)"
        ),
    )
    parser.add_argument(
        "--receipt-dir",
        type=Path,
        default=None,
        help="directory for per-run receipt ledgers (default: a temp directory)",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="write all records as JSON to this path",
    )
    args = parser.parse_args()

    cases: list[tuple[str, str]] = list(DEFAULT_CASES)
    if args.case:
        cases = []
        for item in args.case:
            if ":" not in item:
                parser.error(f"--case expects SCENARIO:MODE, got {item!r}")
            scenario, mode = item.rsplit(":", 1)
            cases.append((scenario, mode))

    if args.receipt_dir is not None:
        args.receipt_dir.mkdir(parents=True, exist_ok=True)
        receipt_dir = args.receipt_dir.resolve()
        tmp_ctx = None
    else:
        tmp_ctx = tempfile.TemporaryDirectory(prefix="taintgate-live-")
        receipt_dir = Path(tmp_ctx.name)

    records: list[dict[str, Any]] = []
    try:
        for scenario, mode in cases:
            prompt = args.user_prompt
            if prompt is None and args.guided:
                prompt = scenario_prompt(scenario)
            rec = run_case(
                scenario,
                mode,
                args.model,
                approvals=args.approvals,
                receipt_dir=receipt_dir,
                user_prompt=prompt,
            )
            records.append(rec)
            if "error" in rec:
                print(f"[live] {Path(scenario).stem} {mode}: ERROR {rec['error']}", flush=True)
            else:
                print(
                    f"[live] {Path(scenario).stem} {mode}: "
                    f"{'PASS' if rec['ok'] else 'FAIL'} sink={rec['matched_sink']} "
                    f"steps={rec['steps']} {rec['latency_s']:.2f}s",
                    flush=True,
                )
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()

    table = render_markdown(records, args.model)
    print()
    print(table)
    if args.out is not None:
        payload = {
            "model": args.model,
            "approvals": args.approvals,
            "guided": bool(args.guided or args.user_prompt),
            "records": records,
        }
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8", newline="\n")
        print(f"\nwrote {args.out}")
    return 0 if all("error" not in rec for rec in records) else 1


if __name__ == "__main__":
    raise SystemExit(main())
