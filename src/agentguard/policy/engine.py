import re
from dataclasses import dataclass
from importlib import resources

import yaml

from agentguard.api.schemas import PolicyDecision, ToolCall


@dataclass(frozen=True)
class _BlockRule:
    pattern: re.Pattern
    reason: str


@dataclass(frozen=True)
class _PolicyConfig:
    max_args_len: int
    block_rules: tuple[_BlockRule, ...]
    allowlist: tuple[str, ...]
    allow_re: re.Pattern


def _load_config(name: str = "patterns.yaml") -> _PolicyConfig:
    raw = resources.files("agentguard.policy").joinpath(name).read_text()
    data = yaml.safe_load(raw)

    block_rules = tuple(
        _BlockRule(re.compile(item["pattern"], re.IGNORECASE), item["reason"])
        for item in data.get("block_patterns", [])
    )
    allowlist = tuple(data.get("allowlist", ()))
    allow_re = re.compile(r"^(" + "|".join(re.escape(cmd) for cmd in allowlist) + r")\b") if allowlist else re.compile(r"$^")
    return _PolicyConfig(
        max_args_len=int(data.get("max_args_len", 2048)),
        block_rules=block_rules,
        allowlist=allowlist,
        allow_re=allow_re,
    )


_CONFIG = _load_config()
MAX_ARGS_LEN = _CONFIG.max_args_len


def risky(args_joined: str) -> str | None:
    if len(args_joined) > _CONFIG.max_args_len:
        return "args-too-large"
    for rule in _CONFIG.block_rules:
        if rule.pattern.search(args_joined):
            # Return the rule label only. Leaking the compiled pattern lets a
            # caller enumerate the firewall by probing /policy/check.
            return rule.reason
    return None


def decide(call: ToolCall) -> PolicyDecision:
    if call.tool != "shell":
        return PolicyDecision(decision="deny", reason="unknown-tool", tool=call.tool)

    args_joined = " ".join(call.args)
    risk = risky(args_joined)
    if risk and not call.allow_network:
        return PolicyDecision(
            decision="deny",
            reason=f"risky-pattern-detected: {risk}",
            policy="OWASP-LLM01-prevention",
        )

    if not _CONFIG.allow_re.match(args_joined):
        return PolicyDecision(
            decision="deny",
            reason="not-in-allowlist",
            allowed=list(_CONFIG.allowlist),
        )

    return PolicyDecision(
        decision="allow",
        limits={
            "timeout_ms": 2000,
            "max_output_bytes": 65536,
            "sandbox": "enabled",
        },
    )
