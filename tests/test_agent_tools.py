import json
import os
import sys
from unittest.mock import Mock, patch

import pytest

sys.path.insert(0, ".")

from triage import llm
from triage.llm import analyze_with_llm
from triage.tools import execute_tool


def _enriched_alert():
    return {
        "alert_id": "R1",
        "timestamp": "2026-01-01T00:00:00",
        "rule_name": "Shadow copies deleted",
        "vendor_severity": "critical",
        "log_source": "Security",
        "host": "SRV-01",
        "user": "analyst-test",
        "src_ip": None,
        "dest_ip": None,
        "raw_log": "vssadmin delete shadows /all /quiet",
        "data_source": "synthetic test",
        "priority": "Critical",
        "score": 90,
        "category_guess": "ransomware",
        "reasons": ["matched ransomware signal (+55)"],
        "ml_category": "ransomware",
        "ml_confidence": 0.9,
        "mitre_id": "T1490",
        "mitre_name": "Inhibit System Recovery",
        "mitre_tactic": "Impact",
    }


def _tool_call(call_id, name, arguments):
    return {
        "id": call_id,
        "type": "function",
        "function": {"name": name, "arguments": json.dumps(arguments)},
    }


def test_agent_executes_selected_tools_and_uses_results():
    responses = [
        {
            "role": "assistant",
            "content": None,
            "tool_calls": [
                _tool_call(
                    "guidance-1", "retrieve_guidance",
                    {"query": "shadow copies deleted vssadmin", "k": 1},
                ),
                _tool_call(
                    "mitre-1", "mitre_lookup",
                    {"text": "vssadmin delete shadows"},
                ),
            ],
        },
        {
            "role": "assistant",
            "content": None,
            "tool_calls": [_tool_call(
                "draft-1", "draft_ticket",
                {
                    "alert_id": "R1",
                    "priority": "Critical",
                    "category": "ransomware",
                    "summary": "Shadow copies were deleted.",
                    "priority_reason": "The command may impair recovery.",
                    "next_steps": ["Review related process activity."],
                    "citations": ["MITRE ATT&CK T1490"],
                },
            )],
        },
        {
            "role": "assistant",
            "content": json.dumps({
                "summary": "Shadow copies were deleted.",
                "priority": "Critical",
                "priority_reason": "The command may impair recovery.",
                "next_steps": ["Review related process activity."],
            }),
            "tool_calls": [],
        },
    ]

    with patch("triage.llm._request_model", side_effect=responses) as request_model:
        result = analyze_with_llm(_enriched_alert())

    assert result["source"].startswith("LLM agent")
    assert [entry["name"] for entry in result["tool_trace"]] == [
        "retrieve_guidance", "mitre_lookup", "draft_ticket",
    ]
    assert all(entry["ok"] for entry in result["tool_trace"])
    assert result["retrieved_passages"]
    assert result["citations"] == [
        passage["source"] for passage in result["retrieved_passages"]
    ]
    assert result["tool_trace"][-1]["result"]["status"] == "draft_pending_human_approval"
    second_turn_messages = request_model.call_args_list[1].args[0]
    assert second_turn_messages[-1]["role"] == "tool"


def test_tool_registry_rejects_out_of_range_retrieval_count():
    with pytest.raises(ValueError, match="from 1 to 5"):
        execute_tool("retrieve_guidance", {"query": "investigation", "k": 6})


def test_tool_registry_rejects_unregistered_arguments():
    with pytest.raises(ValueError, match="Unexpected arguments"):
        execute_tool("mitre_lookup", {"text": "vssadmin", "shell": "cmd"})


def test_groq_request_includes_native_function_tools():
    with patch("triage.llm.requests.post") as post:
        post.return_value.json.return_value = {
            "choices": [{"message": {"role": "assistant", "content": None, "tool_calls": []}}],
        }
        with patch.object(llm, "LLM_PROVIDER", "groq"), \
                patch.dict(os.environ, {"GROQ_API_KEY": "test-key"}):
            llm._request_model([{"role": "user", "content": "test"}])
            first_payload = post.call_args.kwargs["json"]
            llm._request_model([
                {"role": "user", "content": "test"},
                {"role": "assistant", "content": "", "tool_calls": []},
                {
                    "role": "tool", "tool_call_id": "call-1",
                    "name": "retrieve_guidance", "content": "[]",
                },
            ])
        second_payload = post.call_args.kwargs["json"]
        assert first_payload["tool_choice"] == {
            "type": "function",
            "function": {"name": "select_analysis_tool"},
        }
        assert second_payload["tool_choice"] == "auto"
        assert first_payload["tools"] == [llm.GROQ_TOOL_ROUTER]
        assert second_payload["tools"] == llm.TOOL_DEFINITIONS
        assert "response_format" not in first_payload


def test_gemini_conversation_maps_tool_calls_and_results():
    messages = [
        {"role": "system", "content": "system"},
        {"role": "user", "content": "analyze"},
        {
            "role": "assistant",
            "content": "",
            "tool_calls": [_tool_call(
                "guidance-1", "retrieve_guidance", {"query": "vssadmin"},
            )],
        },
        {
            "role": "tool",
            "tool_call_id": "guidance-1",
            "name": "retrieve_guidance",
            "content": json.dumps({"result": "source"}),
        },
    ]

    contents = llm._gemini_contents(messages)

    assert contents[0] == {"role": "user", "parts": [{"text": "analyze"}]}
    assert contents[1]["role"] == "model"
    assert contents[1]["parts"][0]["functionCall"]["name"] == "retrieve_guidance"
    assert contents[2]["parts"][0]["functionResponse"]["response"] == {"result": "source"}


def test_gemini_request_exposes_function_declarations():
    with patch("triage.llm.requests.post") as post:
        post.return_value.json.return_value = {
            "candidates": [{
                "content": {"parts": [{
                    "functionCall": {
                        "name": "retrieve_guidance",
                        "args": {"query": "vssadmin", "k": 1},
                    },
                }]},
            }],
        }
        with patch.object(llm, "LLM_PROVIDER", "gemini"), \
                patch.dict(os.environ, {"GEMINI_API_KEY": "test-key"}):
            result = llm._request_model([{"role": "user", "content": "test"}])
        payload = post.call_args.kwargs["json"]
        assert payload["tools"][0]["functionDeclarations"]
        assert payload["toolConfig"]["functionCallingConfig"]["mode"] == "AUTO"
        assert result["tool_calls"][0]["function"]["name"] == "retrieve_guidance"


def test_ollama_request_includes_native_function_tools():
    with patch("triage.llm.requests.post") as post:
        post.return_value.json.return_value = {
            "message": {
                "role": "assistant",
                "content": "",
                "tool_calls": [{
                    "function": {
                        "name": "retrieve_guidance",
                        "arguments": {"query": "vssadmin", "k": 1},
                    },
                }],
            },
        }
        with patch.object(llm, "LLM_PROVIDER", "ollama"):
            result = llm._request_model([{"role": "user", "content": "test"}])
        payload = post.call_args.kwargs["json"]
        assert payload["tools"] == llm.TOOL_DEFINITIONS
        assert result["tool_calls"][0]["function"]["arguments"]["k"] == 1


def test_openai_requires_a_tool_on_first_turn_then_allows_final_answer():
    assistant_message = Mock()
    assistant_message.model_dump.return_value = {
        "role": "assistant", "content": None, "tool_calls": [],
    }
    completion = Mock(choices=[Mock(message=assistant_message)])

    with patch("triage.llm.OpenAI") as openai_client, \
            patch.object(llm, "LLM_PROVIDER", "openai"), \
            patch.dict(os.environ, {"OPENAI_API_KEY": "test-key"}):
        openai_client.return_value.chat.completions.create.return_value = completion
        llm._request_model([{"role": "user", "content": "analyze"}])
        llm._request_model([
            {"role": "user", "content": "analyze"},
            {"role": "assistant", "content": "", "tool_calls": []},
            {
                "role": "tool", "tool_call_id": "call-1",
                "name": "retrieve_guidance", "content": "[]",
            },
        ])

        calls = openai_client.return_value.chat.completions.create.call_args_list

    assert openai_client.call_args.kwargs == {
        "api_key": "test-key", "timeout": llm.TIMEOUT, "max_retries": 2,
    }
    assert calls[0].kwargs["tool_choice"] == "required"
    assert calls[1].kwargs["tool_choice"] == "auto"
    assert calls[0].kwargs["tools"] == llm.TOOL_DEFINITIONS


def test_agent_reports_plain_text_without_tool_call_clearly():
    response = {
        "role": "assistant",
        "content": '{"summary":"Text only","priority":"High",'
                   '"priority_reason":"Reason","next_steps":["Review logs"]}',
        "tool_calls": [],
    }
    with patch("triage.llm._request_model", return_value=response):
        result = analyze_with_llm(_enriched_alert())

    assert result["source"].startswith("rule_based_fallback")
    assert "Model returned no tool call" in result["source"]


def test_groq_dispatcher_executes_model_selected_tool():
    responses = [
        {
            "role": "assistant",
            "content": None,
            "tool_calls": [_tool_call(
                "select-1", "select_analysis_tool",
                {
                    "tool_name": "retrieve_guidance",
                    "reason": "The alert may involve recovery inhibition.",
                },
            )],
        },
        {
            "role": "assistant",
            "content": json.dumps({
                "summary": "Shadow copies were deleted.",
                "priority": "Critical",
                "priority_reason": "Recovery may be impaired.",
                "next_steps": ["Review related process activity."],
            }),
            "tool_calls": [],
        },
    ]

    with patch.object(llm, "LLM_PROVIDER", "groq"), \
            patch("triage.llm._request_model", side_effect=responses):
        result = analyze_with_llm(_enriched_alert())

    assert result["source"].startswith("LLM agent (groq/")
    assert result["tool_trace"][0]["name"] == "retrieve_guidance"
    assert result["tool_trace"][0]["ok"] is True
    assert result["tool_trace"][0]["selection_reason"] == (
        "The alert may involve recovery inhibition."
    )
    assert result["citations"]


def test_app_trace_shows_why_the_agent_selected_a_tool(monkeypatch):
    import pandas as pd
    import app

    analysis = {
        "summary": "Shadow copies were deleted.",
        "priority": "Critical",
        "priority_reason": "Recovery may be impaired.",
        "next_steps": ["Review related process activity."],
        "citations": ["MITRE ATT&CK T1490"],
        "source": "LLM agent (groq/openai/gpt-oss-20b)",
        "tool_trace": [{
            "name": "retrieve_guidance",
            "ok": True,
            "result": [{"source": "MITRE ATT&CK T1490"}],
            "selection_reason": "The alert may involve recovery inhibition.",
        }],
        "retrieved_passages": [{
            "source": "MITRE ATT&CK T1490", "text": "guidance", "score": 0.9,
        }],
    }
    monkeypatch.setitem(app.STATE, "df", pd.DataFrame([_enriched_alert()]))
    monkeypatch.setitem(app.STATE, "analysis", {})
    monkeypatch.setitem(app.STATE, "rag", {})
    monkeypatch.setattr(app, "analyze_with_llm", lambda _: analysis)

    _, trace = app.run_ai("R1")

    assert "[agent tool] retrieve_guidance returned 1 passages" in trace
    assert "selected because: The alert may involve recovery inhibition." in trace
