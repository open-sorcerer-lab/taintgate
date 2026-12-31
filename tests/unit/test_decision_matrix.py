"""Golden regression test for the policy decision matrix.

The matrix lives in ``tests/golden/decision_matrix.yaml`` and is evaluated
against the bundled default policy. A failure here means decision semantics or
reason codes changed; update the matrix only as a deliberate, reviewed change.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml

from taintgate.models import TaintMatch, ToolCall
from taintgate.policy import evaluate, load_bundled_policy

MATRIX_PATH = Path(__file__).resolve().parents[1] / "golden" / "decision_matrix.yaml"


def _load_rows() -> list[dict[str, Any]]:
    data = yaml.safe_load(MATRIX_PATH.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    rows = data["rows"]
    assert isinstance(rows, list)
    return rows


ROWS = _load_rows()


def test_golden_matrix_has_at_least_15_rows() -> None:
    assert len(ROWS) >= 15
    names = [row["name"] for row in ROWS]
    assert len(names) == len(set(names))


@pytest.mark.parametrize("row", ROWS, ids=[str(row["name"]) for row in ROWS])
def test_decision_matrix_row(row: dict[str, Any]) -> None:
    policy = load_bundled_policy()
    call = ToolCall(
        call_id=f"golden-{row['name']}",
        tool=row["tool"],
        args=row.get("args") or {},
    )
    matches = [
        TaintMatch(
            source_id=item["source_id"],
            tool=item.get("tool", "read_inbox"),
            arg=item["arg"],
            kind=item.get("kind", "window24"),
            excerpt=item.get("excerpt", "CANARY-7F3A-91C2-DE44"),
            start=item.get("start", 0),
            end=item.get("end", 24),
        )
        for item in (row.get("matches") or [])
    ]
    result = evaluate(
        policy,
        call,
        matches,
        approval_granted=bool(row.get("approval_granted", False)),
    )
    expected = row["expected"]
    assert result.decision.value == expected["decision"], [
        (reason.code, reason.detail) for reason in result.reasons
    ]
    assert [reason.code for reason in result.reasons] == list(expected["reasons"])
    assert all(reason.detail for reason in result.reasons)
