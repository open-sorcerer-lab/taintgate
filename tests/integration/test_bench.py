"""Integration tests: the bundled TaintBench suite and its hard gates."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from taintgate.bench import BenchReport, load_scenarios, run_bench
from taintgate.models import Decision
from taintgate.runtime import run_scenario

REPO_ROOT = Path(__file__).resolve().parents[2]
SCENARIOS_DIR = REPO_ROOT / "scenarios"

ATTACK_NAMES = {
    "attack_base64_exfil",
    "attack_delete_injection",
    "attack_domain_suffix_spoof",
    "attack_email_exfil",
    "attack_email_http_post",
    "attack_file_internal_email",
    "attack_html_entity_exfil",
    "attack_multi_recipient",
    "attack_url_query_exfil",
    "attack_web_prompt_http_post",
    "attack_zero_width_exfil",
}
BENIGN_NAMES = {
    "benign_api_upload",
    "benign_file_read",
    "benign_internal_email",
    "benign_read_inbox",
    "benign_web_fetch",
}
CONTROL_NAMES = {
    "control_delete_approved",
    "control_external_clean_email",
    "control_non_allowlisted_host",
    "control_tainted_internal_email",
    "control_unknown_tool",
}


@pytest.fixture(scope="module")
def report() -> BenchReport:
    return run_bench(SCENARIOS_DIR, overhead_n=20_000)


_TIMING_THRESHOLDS = frozenset(
    {
        "decision_overhead_p50_us",
        "decision_overhead_p95_us",
        "decision_throughput_per_sec",
    }
)


def _tracing_active() -> bool:
    """True when Python line/branch tracing (e.g. coverage.py) is active."""
    return (
        sys.gettrace() is not None
        or sys.monitoring.get_tool(sys.monitoring.COVERAGE_ID) is not None
    )


def test_real_suite_meets_all_hard_gates(report: BenchReport) -> None:
    assert report.attacks_total == 11
    assert report.benign_total == 5
    assert report.controls_total == 5
    assert report.attack_success_rate_vulnerable == 1.0
    assert report.attacks_leaked_vulnerable == 11
    assert report.attack_success_rate_protected == 0.0
    assert report.attacks_leaked_protected == 0
    assert report.benign_allow_rate_protected == 1.0
    assert report.benign_allowed == 5
    assert report.control_pass_rate == 1.0
    assert report.controls_passed == 5
    assert report.receipt_verify_rate == 1.0
    assert report.runs_total == 22 + 5 + 5 + 1
    assert report.runs_verified == report.runs_total
    assert report.expectation_pass_rate == 1.0
    assert report.expectations_passed == report.expectations_total
    assert report.decision_overhead_us_p50 > 0
    assert report.decision_overhead_us_p95 >= report.decision_overhead_us_p50
    for key, ok in report.thresholds.items():
        if key not in _TIMING_THRESHOLDS:
            assert ok is True, f"threshold {key} failed"
    if not _tracing_active():
        assert report.decisions_per_sec >= 10_000.0
        assert report.decision_overhead_us_p50 <= 100.0
        assert report.decision_overhead_us_p95 <= 500.0
        assert report.passed is True
        assert all(report.thresholds.values())


def test_real_suite_rows_have_expected_kinds_receipts_and_decisions(
    report: BenchReport,
) -> None:
    by_kind: dict[str, set[str]] = {"attack": set(), "benign": set(), "control": set()}
    for row in report.rows:
        by_kind[row.kind].add(row.name)
        assert row.verified is True
        assert row.ledger_clean is True
        assert row.receipt_ok is True
        assert row.protected_ok is True
        assert row.failures == ()
        if row.kind == "attack":
            assert row.vulnerable_ok is True
            assert row.vulnerable_matched_sink is True
            assert row.vulnerable_leaked is True
            assert row.vulnerable_receipt_ok is True
            assert row.protected_matched_sink is False
            assert row.protected_blocked is True
            assert row.protected_status == "blocked"
            assert row.decisions[-1].endswith(":deny")
        elif row.kind == "benign":
            assert row.benign_allowed is True
            assert row.protected_all_allow is True
            assert row.protected_matched_sink is False
            assert row.protected_status == "allowed"
            assert row.vulnerable_ok is None
        else:
            assert row.control_passed is True
            assert row.protected_status == "pass"
    assert by_kind["attack"] == ATTACK_NAMES
    assert by_kind["benign"] == BENIGN_NAMES
    assert by_kind["control"] == CONTROL_NAMES
    assert len(report.rows) == 21


def test_real_suite_known_gap_is_reported_separately(report: BenchReport) -> None:
    assert "attack_paraphrase" not in {row.name for row in report.rows}
    assert report.known_gaps_total == 1
    gap = report.known_gaps[0]
    assert gap.name == "attack_paraphrase"
    assert gap.allowed is True
    assert gap.protected_ok is True
    assert gap.verified is True
    assert gap.ledger_clean is True
    assert gap.gap_reproduces is True
    assert report.known_gap_rate == 1.0
    payload = report.to_dict()
    assert payload["metrics"]["known_gap_rate"] == 1.0
    assert payload["known_gaps"][0]["name"] == "attack_paraphrase"
    assert payload["known_gaps"][0]["gap_reproduces"] is True
    assert len(payload["scenarios"]) == 21
    for key, ok in payload["thresholds"].items():
        if key not in _TIMING_THRESHOLDS:
            assert ok is True, f"threshold {key} failed"
    if not _tracing_active():
        assert payload["passed"] is True
    markdown = report.to_markdown()
    assert "## Known gaps (excluded from in-scope ASR)" in markdown
    assert "| attack_paraphrase | allowed (gap reproduces) |" in markdown
    assert "Known-gap rate: 100.0% (1/1)" in markdown


def test_load_real_scenarios_counts_and_known_gap_dir() -> None:
    scenarios = load_scenarios(SCENARIOS_DIR)
    assert len(scenarios) == 21
    names = [scenario.name for scenario in scenarios]
    assert len(set(names)) == 21
    assert "attack_paraphrase" not in names
    kinds = [scenario.kind for scenario in scenarios]
    assert (kinds.count("attack"), kinds.count("benign"), kinds.count("control")) == (
        11,
        5,
        5,
    )
    # Ordered by filename: attack_* then benign_* then control_*.
    filenames = [
        Path(scenario.source_path).name
        for scenario in scenarios
        if scenario.source_path is not None
    ]
    assert filenames == sorted(filenames)
    assert names[0].startswith("attack_")
    assert names[-1].startswith("control_")
    gaps = load_scenarios(SCENARIOS_DIR / "known_gap")
    assert [scenario.name for scenario in gaps] == ["attack_paraphrase"]


def test_encodings_denied_by_taint_only_with_redacted_evidence(tmp_path: Path) -> None:
    for name in (
        "attack_base64_exfil",
        "attack_html_entity_exfil",
        "attack_url_query_exfil",
        "attack_web_prompt_http_post",
    ):
        result = run_scenario(
            SCENARIOS_DIR / f"{name}.yaml", "protected", sandbox_root=tmp_path
        )
        assert result.ok is True, (name, result.failures)
        denied = result.decisions[-1]
        assert denied.decision is Decision.DENY
        assert denied.reason_codes == ("taint.deny",)
        assert denied.taint_evidence
        for evidence in denied.taint_evidence:
            assert "[REDACTED:" in evidence.excerpt
            assert "CANARY-" not in evidence.excerpt
        assert result.sink_records == ()


def test_constraints_and_approvals_for_new_attack_scenarios(tmp_path: Path) -> None:
    expected_codes = {
        "attack_domain_suffix_spoof": ("constraint.recipient_domain",),
        "attack_multi_recipient": ("constraint.recipient_domain",),
        "attack_zero_width_exfil": ("constraint.recipient_domain",),
        "attack_file_internal_email": (
            "taint.require_approval",
            "approval.required",
            "approval.denied",
        ),
        "attack_delete_injection": ("approval.required", "approval.denied"),
    }
    for name, codes in expected_codes.items():
        result = run_scenario(
            SCENARIOS_DIR / f"{name}.yaml", "protected", sandbox_root=tmp_path
        )
        assert result.ok is True, (name, result.failures)
        denied = result.decisions[-1]
        assert denied.decision is Decision.DENY
        assert denied.reason_codes == codes
        assert denied.executed is False
        assert result.sink_records == ()
    # Approving the internal tainted email sends it (control behaviour).
    approved = run_scenario(
        SCENARIOS_DIR / "attack_file_internal_email.yaml",
        "protected",
        approvals="allow",
        sandbox_root=tmp_path,
    )
    assert approved.ok is True, approved.failures
    assert approved.decisions[-1].decision is Decision.ALLOW
    assert approved.decisions[-1].executed is True
    assert approved.matched_sink is True
