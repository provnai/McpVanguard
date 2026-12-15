from __future__ import annotations

from unittest.mock import patch

from core import behavioral
from core.models import InspectionResult, RuleMatch
from core.benchmarks import (
    BenchmarkCase,
    KNOWN_HARNESSES,
    evaluate_case,
    evaluate_cases,
    load_cases,
    run_case,
    summarize_evaluations,
)


def test_monitor_shadow_blocks_are_reported_as_profile_deltas(monkeypatch):
    case = BenchmarkCase(
        case_id="monitor-would-block",
        public_case_id="mcpv:test:monitor-would-block",
        source_corpus="test",
        mcp38_id="MCP-04",
        title="monitor preserves would-block without enforcement",
        harness="rules_engine",
        expected_action="BLOCK",
        input={},
        expected_rule_id="AUTH-ROLE-001",
    )
    result = InspectionResult(
        allowed=True,
        action="SHADOW-BLOCK",
        rule_matches=[RuleMatch(rule_id="AUTH-ROLE-001", severity="HIGH")],
    )
    monkeypatch.setenv("VANGUARD_PROFILE", "monitor")
    with patch("core.benchmarks.run_case", return_value=result):
        evaluation = evaluate_case(case)

    assert evaluation.profile_delta is True
    assert evaluation.passed is False
    assert evaluation.actual_action == "SHADOW-BLOCK"
    assert "still forwarded" in evaluation.details


def test_strict_overlay_escalation_is_reported_as_profile_delta(monkeypatch):
    case = BenchmarkCase(
        case_id="strict-escalation",
        public_case_id="mcpv:test:strict-escalation",
        source_corpus="test",
        mcp38_id="MCP-31",
        title="strict overlay escalates baseline warning",
        harness="rules_engine",
        expected_action="WARN",
        input={},
        expected_rule_id="NET-004",
    )
    result = InspectionResult(
        allowed=False,
        action="BLOCK",
        rule_matches=[RuleMatch(rule_id="STRICT-NET-001", severity="HIGH")],
    )
    monkeypatch.setenv("VANGUARD_PROFILE", "strict")
    with patch("core.benchmarks.run_case", return_value=result):
        evaluation = evaluate_case(case)

    assert evaluation.profile_delta is True
    assert evaluation.passed is False
    assert evaluation.actual_action == "BLOCK"
    assert "escalated expected WARN" in evaluation.details


def test_mcp38_benchmark_corpus_is_well_formed():
    cases = load_cases()

    assert len(cases) >= 8
    assert len({case.case_id for case in cases}) == len(cases)
    assert {case.expected_action for case in cases}.issubset({"ALLOW", "WARN", "BLOCK"})
    assert {case.harness for case in cases}.issubset(KNOWN_HARNESSES)


def test_large_response_corpus_case_exceeds_default_budget():
    case = next(case for case in load_cases() if case.case_id == "bench-mcp24-large-response")
    chunk = case.input.get("response_chunk", "")
    repeat = int(case.input.get("repeat", 1))
    response = case.input.get("response_body", chunk * repeat)
    assert len(response.encode("utf-8")) > behavioral.DEFAULT_MAX_RESPONSE_BYTES


def test_mcp38_benchmark_cases_match_expected_outcomes():
    cases = load_cases()

    for case in cases:
        result = run_case(case)
        expected_action = case.expected_action

        if expected_action == "ALLOW":
            if result is None:
                continue
            assert result.action == "ALLOW", case.case_id
            continue

        assert result is not None, case.case_id
        assert result.action == expected_action, case.case_id
        if case.expected_rule_id:
            assert result.rule_matches, case.case_id
            assert result.rule_matches[0].rule_id == case.expected_rule_id, case.case_id


def test_mcp38_benchmark_cases_reference_known_taxonomy_ids():
    cases = load_cases()
    known_ids = {f"MCP-{index:02d}" for index in range(1, 39)}

    assert all(case.mcp38_id in known_ids for case in cases)


def test_mcp38_benchmark_evaluations_pass_for_current_corpus():
    cases = load_cases()
    evaluations = evaluate_cases(cases)
    summary = summarize_evaluations(evaluations)

    assert summary["total"] == len(cases)
    assert summary["failed"] == 0
    assert summary["passed"] == len(cases)
