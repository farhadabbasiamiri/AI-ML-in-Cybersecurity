"""Safe tools exposed to the LLM agent.

Only read-only analysis functions and draft ticket generation are exposed.
There is no tool that changes a host, account, network, or ticket state.
"""
import json
from typing import Any, Dict

from .mitre import mitre_lookup
from .parser import parse_alert
from .rag import retrieve
from .scorer import score_alert


def draft_ticket(
    alert_id: str,
    priority: str,
    category: str,
    summary: str,
    next_steps: list,
    citations: list,
    priority_reason: str = "",
) -> Dict[str, Any]:
    """Create an in-memory draft; human approval is still required."""
    return {
        "alert_id": alert_id,
        "priority": priority,
        "category": category,
        "summary": summary,
        "priority_reason": priority_reason,
        "next_steps": next_steps,
        "citations": citations,
        "status": "draft_pending_human_approval",
    }


TOOLS = {
    "parse_alert": lambda raw_alert: parse_alert(raw_alert),
    "score_alert": lambda parsed_alert: score_alert(parsed_alert),
    "mitre_lookup": lambda text: mitre_lookup(text),
    "retrieve_guidance": lambda query, k=3: retrieve(query, k=int(k)),
    "draft_ticket": draft_ticket,
}

TOOL_DEFINITIONS = [
    {
        "type": "function",
        "function": {
            "name": "parse_alert",
            "description": "Normalize one raw SIEM alert into standard fields.",
            "parameters": {
                "type": "object",
                "properties": {"raw_alert": {"type": "object"}},
                "required": ["raw_alert"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "score_alert",
            "description": "Calculate the transparent rule-based score and category.",
            "parameters": {
                "type": "object",
                "properties": {"parsed_alert": {"type": "object"}},
                "required": ["parsed_alert"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "mitre_lookup",
            "description": "Map alert behavior to a MITRE ATT&CK technique.",
            "parameters": {
                "type": "object",
                "properties": {"text": {"type": "string"}},
                "required": ["text"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "retrieve_guidance",
            "description": "Retrieve relevant MITRE and SOC playbook guidance.",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                    "k": {"type": "integer", "minimum": 1, "maximum": 5},
                },
                "required": ["query"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "draft_ticket",
            "description": "Create a ticket draft for later human approval; never finalizes a ticket.",
            "parameters": {
                "type": "object",
                "properties": {
                    "alert_id": {"type": "string"},
                    "priority": {"type": "string"},
                    "category": {"type": "string"},
                    "summary": {"type": "string"},
                    "priority_reason": {"type": "string"},
                    "next_steps": {"type": "array", "items": {"type": "string"}},
                    "citations": {"type": "array", "items": {"type": "string"}},
                },
                "required": [
                    "alert_id", "priority", "category", "summary",
                    "next_steps", "citations",
                ],
            },
        },
    },
]


def execute_tool(name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
    """Execute one explicitly registered tool and return JSON-safe output."""
    if name not in TOOLS:
        raise ValueError(f"Unknown tool requested: {name}")
    if not isinstance(arguments, dict):
        raise ValueError("Tool arguments must be a JSON object")
    allowed_arguments = {
        "parse_alert": {"raw_alert"},
        "score_alert": {"parsed_alert"},
        "mitre_lookup": {"text"},
        "retrieve_guidance": {"query", "k"},
        "draft_ticket": {
            "alert_id", "priority", "category", "summary", "priority_reason",
            "next_steps", "citations",
        },
    }[name]
    unknown_arguments = set(arguments) - allowed_arguments
    if unknown_arguments:
        raise ValueError(f"Unexpected arguments for {name}: {sorted(unknown_arguments)}")
    if name == "parse_alert" and isinstance(arguments.get("raw_alert"), str):
        arguments = {
            **arguments,
            "raw_alert": json.loads(arguments["raw_alert"]),
        }
    if name == "parse_alert" and not isinstance(arguments.get("raw_alert"), dict):
        raise ValueError("parse_alert requires raw_alert to be a JSON object")
    if name == "score_alert" and not isinstance(arguments.get("parsed_alert"), dict):
        raise ValueError("score_alert requires parsed_alert to be a JSON object")
    if name == "mitre_lookup" and not isinstance(arguments.get("text"), str):
        raise ValueError("mitre_lookup requires text to be a string")
    if name == "retrieve_guidance":
        if not isinstance(arguments.get("query"), str):
            raise ValueError("retrieve_guidance requires query to be a string")
        k = arguments.get("k", 3)
        if isinstance(k, bool) or not isinstance(k, int) or not 1 <= k <= 5:
            raise ValueError("retrieve_guidance k must be an integer from 1 to 5")
    if name == "draft_ticket":
        required = {
            "alert_id", "priority", "category", "summary", "next_steps", "citations",
        }
        missing = required - set(arguments)
        if missing:
            raise ValueError(f"Missing arguments for draft_ticket: {sorted(missing)}")
        if arguments["priority"] not in ("Low", "Medium", "High", "Critical"):
            raise ValueError("draft_ticket priority must be Low, Medium, High, or Critical")
        for field in ("alert_id", "category", "summary"):
            if not isinstance(arguments[field], str):
                raise ValueError(f"draft_ticket {field} must be a string")
        for field in ("next_steps", "citations"):
            if (not isinstance(arguments[field], list)
                    or any(not isinstance(item, str) for item in arguments[field])):
                raise ValueError(f"draft_ticket {field} must be an array of strings")
        if "priority_reason" in arguments and not isinstance(arguments["priority_reason"], str):
            raise ValueError("draft_ticket priority_reason must be a string")

    result = TOOLS[name](**arguments)
    if name == "parse_alert":
        text_fields = (
            "alert_id", "timestamp", "rule_name", "vendor_severity", "log_source",
            "host", "user", "raw_log", "data_source",
        )
        if any(not isinstance(result.get(field), str) for field in text_fields):
            raise ValueError("parse_alert returned a non-string value for a text field")
        if any(result.get(field) is not None and not isinstance(result[field], str)
               for field in ("src_ip", "dest_ip")):
            raise ValueError("parse_alert returned a non-string IP value")
    if name == "score_alert":
        parsed = arguments["parsed_alert"]
        text_fields = ("rule_name", "raw_log", "host", "user", "vendor_severity")
        if any(not isinstance(parsed.get(field), str) for field in text_fields):
            raise ValueError("score_alert requires string values for parsed text fields")
    json.dumps(result)
    return result
