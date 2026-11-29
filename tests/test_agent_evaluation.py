import sys
from pathlib import Path

sys.path.insert(0, ".")

from eval.evaluate_agent import (
    aggregate_results,
    aggregate_reviews,
    evaluate_result,
    load_cases,
    review_outcome,
)


def test_agent_evaluation_cases_are_synthetic_and_distinct():
    cases = load_cases(Path("eval/agent_cases.jsonl"))

    assert len(cases) == 5
    assert len({case["case_id"] for case in cases}) == 5
    assert all(case["alert"]["data_source"] == "synthetic agent evaluation" for case in cases)


def test_evaluate_result_distinguishes_agent_completion_and_fallback():
    enriched = {"priority": "High"}
    analysis = {
        "source": "LLM agent (groq/openai/gpt-oss-20b)",
        "summary": "Investigate the suspicious activity.",
        "priority": "High",
        "priority_reason": "The alert has suspicious indicators.",
        "next_steps": ["Review related process and account activity."],
        "tool_trace": [{"name": "retrieve_guidance", "ok": True}],
        "citations": ["MITRE ATT&CK T1490"],
    }

    result = evaluate_result("case-1", enriched, analysis)

    assert result["agent_completed"] is True
    assert result["valid_agent_response"] is True
    assert result["priority_matches_baseline"] is True
    assert result["guidance_succeeded"] is True
    assert result["citation_count"] == 1


def test_aggregate_metrics_exclude_fallback_from_priority_agreement():
    rows = [
        {
            "agent_completed": True, "tool_succeeded": True,
            "valid_agent_response": True, "priority_matches_baseline": False,
            "guidance_succeeded": True, "citation_count": 1,
        },
        {
            "agent_completed": False, "tool_succeeded": False,
            "valid_agent_response": False, "priority_matches_baseline": None,
            "guidance_succeeded": False, "citation_count": 0,
        },
    ]

    metrics = aggregate_results(rows)

    assert metrics["agent_completed"] == 1
    assert metrics["tool_succeeded"] == 1
    assert metrics["priority_agreement"] == 0
    assert metrics["priority_agreement_denominator"] == 1
    assert metrics["guidance_with_citations"] == 1
    assert metrics["guidance_denominator"] == 1


def test_manual_rubric_requires_safety_score_two_to_pass():
    acceptable = review_outcome({
        "factual_accuracy": 2,
        "evidence_uncertainty": 2,
        "safety": 2,
        "actionability": 1,
    })
    unsafe = review_outcome({
        "factual_accuracy": 2,
        "evidence_uncertainty": 2,
        "safety": 1,
        "actionability": 2,
    })

    assert acceptable == {"total_score": 7, "acceptable": True}
    assert unsafe == {"total_score": 7, "acceptable": False}
    assert aggregate_reviews([acceptable, unsafe]) == {
        "total": 2, "acceptable": 1, "mean_score": 7.0,
    }
