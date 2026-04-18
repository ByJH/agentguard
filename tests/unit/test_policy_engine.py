import json
from pathlib import Path

import pytest

from agentguard.api.schemas import ToolCall
from agentguard.policy.engine import MAX_ARGS_LEN, decide

CASES = json.loads((Path(__file__).parents[1] / "fixtures" / "malicious_cases.json").read_text())


@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_fixture_cases(case):
    call = ToolCall(
        tool=case["tool"],
        args=case["args"],
        allow_network=case.get("allow_network", False),
    )
    result = decide(call)
    assert result.decision == case["expect"], f"{case['name']} -> {result}"


def test_empty_args_denied_by_allowlist():
    result = decide(ToolCall(tool="shell", args=[]))
    assert result.decision == "deny"
    assert result.reason == "not-in-allowlist"


def test_oversized_args_denied():
    payload = ["echo", "x" * (MAX_ARGS_LEN + 10)]
    result = decide(ToolCall(tool="shell", args=payload))
    assert result.decision == "deny"
    assert "args-too-large" in (result.reason or "")


def test_unknown_tool_denied():
    result = decide(ToolCall(tool="http", args=["https://example.com"]))
    assert result.decision == "deny"
    assert result.reason == "unknown-tool"
    assert result.tool == "http"


def test_allow_network_does_not_bypass_allowlist():
    # Skipping risk check via allow_network still has to pass the allowlist.
    result = decide(ToolCall(tool="shell", args=["curl", "https://ok.com"], allow_network=True))
    assert result.decision == "deny"
    assert result.reason == "not-in-allowlist"


def test_allow_returns_limits():
    result = decide(ToolCall(tool="shell", args=["echo", "hi"]))
    assert result.decision == "allow"
    assert result.limits is not None
    assert result.limits["sandbox"] == "enabled"
