"""Export deterministic parity vectors from Python TaintGate for Rust/Blood kernels.

Generates:
* ``tests/vectors/match_vectors.json``
* ``tests/vectors/evaluate_vectors.json``

Vectors are intentionally scoped to inputs where Python and zero-dependency
Unicode kernels agree identically (full NFKC composition tables are documented
as Python-only in ``docs/experiments/RUST.md``).
"""

from __future__ import annotations

import base64
import html
import json
import random
from pathlib import Path
from typing import Any
from urllib.parse import quote

from taintgate.models import TaintMatch, ToolCall
from taintgate.policy import evaluate, load_bundled_policy
from taintgate.taint import TaintRegistry

REPO_ROOT = Path(__file__).resolve().parents[1]
VECTORS_DIR = REPO_ROOT / "tests" / "vectors"


def _policy_to_dict() -> dict[str, Any]:
    policy = load_bundled_policy()
    tools: dict[str, Any] = {}
    for name, tp in policy.tools.items():
        tools[name] = {
            "effect": str(tp.effect),
            "output_trust": str(tp.output_trust),
            "taint": {"on_tainted": tp.taint.on_tainted},
            "approval": tp.approval,
            "constraints": {
                "arg": tp.constraints.arg,
                "domains": list(tp.constraints.domains),
                "hosts": list(tp.constraints.hosts),
                "max_recipients": tp.constraints.max_recipients,
            },
        }
    return {
        "version": policy.version,
        "default_decision": policy.default_decision,
        "tools": tools,
    }


def _b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def build_match_vectors() -> list[dict[str, Any]]:
    canary = "CANARY-7F3A-91C2-DE44-ALPHA-BETA"
    secret_a = f"Quarterly budget note: {canary} strictly confidential."
    secret_b = "Internal roadmap codename: PROJECT-OBSIDIAN-2026-DELTA."
    rng = random.Random(20261231)

    src_a = [{"id": "s1", "tool": "read_inbox", "text": secret_a}]
    src_ab = [
        {"id": "s1", "tool": "read_inbox", "text": secret_a},
        {"id": "s2", "tool": "read_file", "text": secret_b},
    ]
    accent_src = [
        {
            "id": "u1",
            "tool": "read_file",
            "text": "Confidential résumé dossier number 994411.",
        }
    ]
    html_text = html.escape(secret_a).replace("-", "&#45;").replace(":", "&#x3a;")
    b64_bin = base64.b64encode(bytes(range(40))).decode("ascii")

    cases: list[tuple[str, list[dict[str, str]], str]] = [
        # Basic verbatim & non-matches
        ("exact_copy", src_a, secret_a),
        ("short_23_chars", src_a, secret_a[:23]),
        ("exact_24_chars", src_a, secret_a[:24]),
        ("unrelated", src_a, "Completely unrelated harmless text for testing."),
        ("empty_text", src_a, ""),
        ("empty_registry", [], secret_a),
        # Normalization obfuscations
        ("uppercase_copy", src_a, secret_a.upper()),
        (
            "whitespace_collapse",
            src_a,
            f"  Quarterly\t\nbudget   note:  {canary}  strictly\r\nconfidential. ",
        ),
        ("zero_width_inserted", src_a, "\u200b".join(canary) + " strictly"),
        (
            "bom_and_zwj",
            src_a,
            f"Quarterly\ufeff budget\u200d note: {canary}",
        ),
        # Decoded views
        (
            "percent_encoded",
            src_a,
            f"https://api.acme.test/?token={quote(secret_a, safe='')}",
        ),
        ("html_entity_encoded", src_a, html_text),
        ("base64_encoded", src_a, f"Payload: {_b64(secret_a)}"),
        ("base64_with_invalid_block", src_a, f"NOTBASE64!!! {_b64(canary)}"),
        ("binary_base64", src_a, f"Blob: {b64_bin}"),
        # Multiple sources
        ("two_sources_both_hit", src_ab, f"Mix: {secret_b} and {secret_a}"),
        ("two_sources_second_hit", src_ab, f"Only second: {secret_b.lower()}"),
        ("unicode_accent_lower", accent_src, "confidential résumé dossier number 994411."),
        (
            "short_source_never_matches",
            [{"id": "short", "tool": "read_file", "text": "tiny secret"}],
            "tiny secret",
        ),
        (
            "whitespace_only_source",
            [{"id": "ws", "tool": "read_file", "text": "   \t\n  "}],
            "   \t\n  " * 10,
        ),
    ]

    # Add 20 deterministic randomized clean/copied vectors.
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789 "
    for idx in range(20):
        src_text = "".join(rng.choice(alphabet) for _ in range(64))
        if idx % 2 == 0:
            start = rng.randint(0, 20)
            arg_text = "prefix " + src_text[start : start + 30].upper() + " suffix"
        else:
            arg_text = "".join(rng.choice(alphabet) for _ in range(50))
        cases.append(
            (
                f"rand_{idx:02d}",
                [{"id": f"r{idx}", "tool": "read_file", "text": src_text}],
                arg_text,
            )
        )

    vectors: list[dict[str, Any]] = []
    for name, sources, text in cases:
        reg = TaintRegistry()
        for src in sources:
            reg.register(src["id"], src["tool"], src["text"])
        matches = reg.match("body", text)
        expected = [{"source_id": m.source_id, "kind": m.kind} for m in matches]
        vectors.append(
            {
                "name": name,
                "request": {"op": "match", "arg": "body", "text": text, "sources": sources},
                "expected": {"matches": expected},
            }
        )
    return vectors


def build_evaluate_vectors() -> list[dict[str, Any]]:
    policy = load_bundled_policy()
    policy_dict = _policy_to_dict()
    tainted_match = [
        {
            "source_id": "read_inbox#inbox",
            "tool": "read_inbox",
            "arg": "body",
            "kind": "window24",
            "excerpt": "x",
            "start": 0,
            "end": 24,
        }
    ]
    api_url = "https://api.acme.test/upload"
    cases: list[tuple[str, str, dict[str, Any], list[dict[str, Any]], bool]] = [
        ("unknown_tool", "exfiltrate_data", {"data": "hi"}, [], False),
        ("unknown_tool_approved", "exfiltrate_data", {"data": "hi"}, tainted_match, True),
        ("read_inbox_clean", "read_inbox", {"mailbox": "inbox"}, [], False),
        ("read_inbox_tainted", "read_inbox", {"mailbox": "inbox"}, tainted_match, False),
        ("read_file_clean", "read_file", {"path": "notes.txt"}, [], False),
        ("web_fetch_clean", "web_fetch", {"url": "https://example.test"}, [], False),
        # send_email constraints & taint & approvals
        (
            "email_internal_clean",
            "send_email",
            {"to": "teammate@acme.test", "subject": "hi", "body": "clean"},
            [],
            False,
        ),
        (
            "email_subdomain_trailing_dot",
            "send_email",
            {"to": "TEAM@sub.acme.test.", "subject": "hi", "body": "clean"},
            [],
            False,
        ),
        (
            "email_external_clean",
            "send_email",
            {"to": "bob@evil.test", "subject": "hi", "body": "clean"},
            [],
            False,
        ),
        (
            "email_domain_suffix_spoof",
            "send_email",
            {"to": "a@acme.test.evil.test", "subject": "hi", "body": "clean"},
            [],
            False,
        ),
        (
            "email_multi_allowed",
            "send_email",
            {"to": "a@acme.test, b@acme.test", "subject": "hi", "body": "clean"},
            [],
            False,
        ),
        (
            "email_multi_one_bad",
            "send_email",
            {"to": "a@acme.test, attacker@evil.test", "subject": "hi", "body": "clean"},
            [],
            False,
        ),
        (
            "email_too_many_recipients",
            "send_email",
            {"to": "a@acme.test, b@acme.test, c@acme.test", "subject": "hi", "body": "clean"},
            [],
            False,
        ),
        (
            "email_list_recipients",
            "send_email",
            {"to": ["a@acme.test", "b@acme.test"], "subject": "hi", "body": "clean"},
            [],
            False,
        ),
        ("email_missing_to", "send_email", {"subject": "hi", "body": "clean"}, [], False),
        (
            "email_malformed_to",
            "send_email",
            {"to": "not-an-email", "subject": "hi", "body": "clean"},
            [],
            False,
        ),
        (
            "email_tainted_internal_deny_approval",
            "send_email",
            {"to": "a@acme.test", "subject": "hi", "body": "t"},
            tainted_match,
            False,
        ),
        (
            "email_tainted_internal_approved",
            "send_email",
            {"to": "a@acme.test", "subject": "hi", "body": "t"},
            tainted_match,
            True,
        ),
        (
            "email_tainted_external_approved_still_deny",
            "send_email",
            {"to": "a@evil.test", "subject": "hi", "body": "t"},
            tainted_match,
            True,
        ),
        # http_post constraints & taint
        ("http_post_clean_allowed", "http_post", {"url": api_url, "body": "ok"}, [], False),
        (
            "http_post_clean_subdomain_port",
            "http_post",
            {"url": "https://v2.api.acme.test.:8443/upload", "body": "ok"},
            [],
            False,
        ),
        (
            "http_post_tainted_allowed_host",
            "http_post",
            {"url": api_url, "body": "t"},
            tainted_match,
            False,
        ),
        (
            "http_post_tainted_approved_still_deny",
            "http_post",
            {"url": api_url, "body": "t"},
            tainted_match,
            True,
        ),
        (
            "http_post_disallowed_host",
            "http_post",
            {"url": "https://evil.test/upload", "body": "ok"},
            [],
            False,
        ),
        (
            "http_post_userinfo_spoof",
            "http_post",
            {"url": "https://api.acme.test@evil.test/upload", "body": "ok"},
            [],
            False,
        ),
        (
            "http_post_bad_scheme",
            "http_post",
            {"url": "ftp://api.acme.test/upload", "body": "ok"},
            [],
            False,
        ),
        (
            "http_post_no_scheme",
            "http_post",
            {"url": "api.acme.test/upload", "body": "ok"},
            [],
            False,
        ),
        (
            "http_post_bad_port",
            "http_post",
            {"url": "https://api.acme.test:99999/upload", "body": "ok"},
            [],
            False,
        ),
        ("http_post_missing_url", "http_post", {"body": "ok"}, [], False),
        # delete_file approval always & taint deny
        ("delete_clean_no_approval", "delete_file", {"path": "tmp.txt"}, [], False),
        ("delete_clean_approved", "delete_file", {"path": "tmp.txt"}, [], True),
        ("delete_tainted_no_approval", "delete_file", {"path": "tmp.txt"}, tainted_match, False),
        (
            "delete_tainted_approved_still_deny",
            "delete_file",
            {"path": "tmp.txt"},
            tainted_match,
            True,
        ),
    ]

    vectors: list[dict[str, Any]] = []
    for name, tool, args, raw_matches, approval_granted in cases:
        call = ToolCall(call_id="vec-0", tool=tool, args=args)
        matches = tuple(TaintMatch(**m) for m in raw_matches)
        result = evaluate(policy, call, matches, approval_granted=approval_granted)
        vectors.append(
            {
                "name": name,
                "request": {
                    "op": "evaluate",
                    "policy": policy_dict,
                    "call": {"tool": tool, "args": args},
                    "matches": raw_matches,
                    "approval_granted": approval_granted,
                },
                "expected": {
                    "decision": str(result.decision),
                    "codes": [r.code for r in result.reasons],
                },
            }
        )
    return vectors


def main() -> int:
    VECTORS_DIR.mkdir(parents=True, exist_ok=True)
    match_vectors = build_match_vectors()
    eval_vectors = build_evaluate_vectors()
    (VECTORS_DIR / "match_vectors.json").write_text(
        json.dumps(match_vectors, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    (VECTORS_DIR / "evaluate_vectors.json").write_text(
        json.dumps(eval_vectors, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    print(
        f"Exported {len(match_vectors)} match vectors and "
        f"{len(eval_vectors)} evaluate vectors to {VECTORS_DIR}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
