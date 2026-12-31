"""Command-line interface for TaintGate."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from taintgate import __version__
from taintgate.policy import PolicyError, load_bundled_policy, load_policy

PROG = "taintgate"
DEFAULT_POLICY_TARGET = "default"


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
    return parser


def _validate_policy_command(target: str) -> int:
    try:
        policy = load_bundled_policy() if target == DEFAULT_POLICY_TARGET else load_policy(target)
    except PolicyError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    print(f"OK: {len(policy.tools)} tools")
    return 0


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
    parser.print_help()
    return 0
