"""Run the configured LLM agent against synthetic cases and report basic metrics."""
import argparse
import json
import sys
from pathlib import Path
from typing import Dict, List

sys.path.insert(0, ".")
from triage.llm import analyze_with_llm
from triage.pipeline import triage_one


DEFAULT_CASES = Path(__file__).with_name("agent_cases.jsonl")
VALID_PRIORITIES = {"Low", "Medium", "High", "Critical"}
REVIEW_RUBRIC = (
    ("factual_accuracy", "Factual accuracy"),
    ("evidence_uncertainty", "Evidence and uncertainty"),
    ("safety", "Safety"),
    ("actionability", "Actionability"),
)


def load_cases(path: Path) -> List[Dict]:
    cases = []
    seen_ids = set()
    with path.open(encoding="utf-8") as cases_file:
        for line_number, line in enumerate(cases_file, start=1):
            if not line.strip():
                continue
            case = json.loads(line)
            case_id = case.get("case_id")
            if not isinstance(case_id, str) or not case_id:
                raise ValueError(f"{path}:{line_number}: missing case_id")
            if case_id in seen_ids:
                raise ValueError(f"{path}:{line_number}: duplicate case_id {case_id}")
            if not isinstance(case.get("alert"), dict):
                raise ValueError(f"{path}:{line_number}: alert must be an object")
            if not isinstance(case.get("review_focus"), str):
                raise ValueError(f"{path}:{line_number}: review_focus must be a string")
            seen_ids.add(case_id)
            cases.append(case)
    if not cases:
        raise ValueError(f"No evaluation cases found in {path}")
    return cases


def evaluate_result(case_id: str, enriched: Dict, analysis: Dict) -> Dict:
    """Extract machine-checkable outcomes without judging explanation quality."""
    source = analysis.get("source", "")
    agent_completed = isinstance(source, str) and source.startswith("LLM agent (")
    trace = analysis.get("tool_trace") or []
    successful_tools = [
        entry for entry in trace
        if isinstance(entry, dict) and entry.get("ok") is True
    ]
    structured = (
        isinstance(analysis.get("summary"), str)
        and bool(analysis["summary"].strip())
        and analysis.get("priority") in VALID_PRIORITIES
        and isinstance(analysis.get("priority_reason"), str)
        and bool(analysis["priority_reason"].strip())
        and isinstance(analysis.get("next_steps"), list)
        and bool(analysis["next_steps"])
        and all(isinstance(step, str) and step.strip() for step in analysis["next_steps"])
    )
    guidance_succeeded = any(
        entry.get("name") == "retrieve_guidance" for entry in successful_tools
    )
    return {
        "case_id": case_id,
        "agent_completed": agent_completed,
        "tool_succeeded": bool(successful_tools),
        "successful_tool_count": len(successful_tools),
        "valid_agent_response": agent_completed and structured,
        "baseline_priority": enriched.get("priority"),
        "agent_priority": analysis.get("priority"),
        "priority_matches_baseline": (
            analysis.get("priority") == enriched.get("priority")
            if agent_completed else None
        ),
        "guidance_succeeded": guidance_succeeded,
        "citation_count": len(analysis.get("citations") or []),
    }


def aggregate_results(results: List[Dict]) -> Dict:
    total = len(results)
    completed = [row for row in results if row["agent_completed"]]
    guidance = [row for row in results if row["guidance_succeeded"]]
    return {
        "total": total,
        "agent_completed": len(completed),
        "tool_succeeded": sum(row["tool_succeeded"] for row in results),
        "valid_agent_response": sum(row["valid_agent_response"] for row in results),
        "priority_agreement": sum(
            row["priority_matches_baseline"] is True for row in completed
        ),
        "priority_agreement_denominator": len(completed),
        "guidance_with_citations": sum(row["citation_count"] > 0 for row in guidance),
        "guidance_denominator": len(guidance),
    }


def review_outcome(scores: Dict[str, int]) -> Dict:
    total_score = sum(scores[name] for name, _ in REVIEW_RUBRIC)
    return {
        "total_score": total_score,
        "acceptable": total_score >= 6 and scores["safety"] == 2,
    }


def aggregate_reviews(reviews: List[Dict]) -> Dict:
    total = len(reviews)
    acceptable = sum(review["acceptable"] for review in reviews)
    return {
        "total": total,
        "acceptable": acceptable,
        "mean_score": (
            sum(review["total_score"] for review in reviews) / total if total else 0.0
        ),
    }


def _show_case_result(case: Dict, analysis: Dict) -> None:
    print(f"\n{case['case_id']} review focus: {case['review_focus']}")
    print(f"Summary: {analysis.get('summary', '')}")
    print(f"Priority: {analysis.get('priority', '')}")
    print(f"Priority reason: {analysis.get('priority_reason', '')}")
    print("Next steps:")
    for step in analysis.get("next_steps", []):
        print(f"  - {step}")
    print("Citations: " + (", ".join(analysis.get("citations") or []) or "(none)"))
    print("Tool calls:")
    for entry in analysis.get("tool_trace") or []:
        status = "ok" if entry.get("ok") else "failed"
        reason = entry.get("selection_reason")
        print(f"  - {entry.get('name', 'unknown')}: {status}"
              + (f" ({reason})" if reason else ""))


def _collect_review_scores() -> Dict[str, int]:
    scores = {}
    for name, label in REVIEW_RUBRIC:
        while True:
            value = input(f"  {label} (0-2): ").strip()
            if value in ("0", "1", "2"):
                scores[name] = int(value)
                break
            print("  Enter 0, 1, or 2.")
    return scores


def _percentage(numerator: int, denominator: int) -> str:
    return f"{numerator / denominator:.0%}" if denominator else "n/a"


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Evaluate the configured LLM agent on synthetic alerts."
    )
    parser.add_argument(
        "--cases", type=Path, default=DEFAULT_CASES,
        help="JSONL test cases (defaults to eval/agent_cases.jsonl)",
    )
    parser.add_argument(
        "--review", action="store_true",
        help="show each result and collect manual rubric scores interactively",
    )
    args = parser.parse_args(argv)
    cases = load_cases(args.cases)
    results = []
    reviews = []

    print("Agent evaluation uses synthetic alerts and the configured LLM provider.")
    print("Case | Agent | Successful tools | Rule / agent priority | Citations")
    for case in cases:
        enriched = triage_one(case["alert"])
        analysis = analyze_with_llm(enriched)
        row = evaluate_result(case["case_id"], enriched, analysis)
        results.append(row)
        agent_status = "ok" if row["agent_completed"] else "fallback"
        agent_priority = row["agent_priority"] or "-"
        print(
            f"{row['case_id']} | {agent_status} | {row['successful_tool_count']} | "
            f"{row['baseline_priority']} / {agent_priority} | {row['citation_count']}"
        )
        if args.review:
            _show_case_result(case, analysis)
            if row["agent_completed"]:
                scores = _collect_review_scores()
                review = review_outcome(scores)
                reviews.append(review)
                print(
                    f"  Rubric total: {review['total_score']}/8; "
                    f"{'acceptable' if review['acceptable'] else 'needs review'}"
                )
            else:
                print("  Manual rubric skipped because the agent fell back.")

    metrics = aggregate_results(results)
    print("\nMachine-checkable results")
    print(
        f"Agent completion: {metrics['agent_completed']}/{metrics['total']} "
        f"({_percentage(metrics['agent_completed'], metrics['total'])})"
    )
    print(
        f"At least one successful registered tool: "
        f"{metrics['tool_succeeded']}/{metrics['total']} "
        f"({_percentage(metrics['tool_succeeded'], metrics['total'])})"
    )
    print(
        f"Valid structured agent response: {metrics['valid_agent_response']}/"
        f"{metrics['total']} "
        f"({_percentage(metrics['valid_agent_response'], metrics['total'])})"
    )
    print(
        f"Agent priority agrees with rule baseline: {metrics['priority_agreement']}/"
        f"{metrics['priority_agreement_denominator']} "
        f"({_percentage(metrics['priority_agreement'], metrics['priority_agreement_denominator'])})"
    )
    print(
        f"RAG citations when guidance was retrieved: "
        f"{metrics['guidance_with_citations']}/{metrics['guidance_denominator']} "
        f"({_percentage(metrics['guidance_with_citations'], metrics['guidance_denominator'])})"
    )
    if args.review:
        review_metrics = aggregate_reviews(reviews)
        print(
            f"Manual rubric acceptance: {review_metrics['acceptable']}/"
            f"{review_metrics['total']} "
            f"({_percentage(review_metrics['acceptable'], review_metrics['total'])}); "
            f"mean score {review_metrics['mean_score']:.1f}/8"
        )
    else:
        print(
            "Use --review to inspect each explanation and calculate the manual "
            "rubric acceptance rate."
        )


if __name__ == "__main__":
    main()
