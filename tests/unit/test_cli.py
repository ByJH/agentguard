import json
import sys

from typer.testing import CliRunner

from agentguard.cli import guarded_run as cli

runner = CliRunner()


class _FakeResp:
    def __init__(self, status_code, payload):
        self.status_code = status_code
        self._payload = payload

    def json(self):
        return self._payload


def test_policy_check_allow_prints_json_and_exits_zero(monkeypatch):
    payload = {"decision": "allow", "limits": {"sandbox": "enabled"}}
    monkeypatch.setattr(cli, "_post", lambda p, j, timeout: _FakeResp(200, payload))
    result = runner.invoke(cli.app, ["policy", "check", "echo", "hi"])
    assert result.exit_code == 0
    assert json.loads(result.stdout.strip()) == payload


def test_policy_check_deny_prints_detail_and_exits_one(monkeypatch):
    detail = {"decision": "deny", "reason": "risky-pattern-detected: ...", "policy": "OWASP-LLM01-prevention"}
    monkeypatch.setattr(cli, "_post", lambda p, j, timeout: _FakeResp(403, {"detail": detail}))
    result = runner.invoke(cli.app, ["policy", "check", "curl", "https://x.com"])
    assert result.exit_code == 1
    assert json.loads(result.stdout.strip()) == detail


def test_run_subcommand_allowed_path(monkeypatch):
    # First call is the policy check, second is the sandbox run.
    responses = iter([
        _FakeResp(200, {"decision": "allow", "limits": {}}),
        _FakeResp(200, {
            "success": True, "stdout": "hi\n", "stderr": "",
            "exit_code": 0, "execution_time_ms": 5.0, "sandbox": "docker-alpine",
        }),
    ])
    monkeypatch.setattr(cli, "_post", lambda p, j, timeout: next(responses))
    result = runner.invoke(cli.app, ["run", "echo", "hi"])
    assert result.exit_code == 0
    assert "[ALLOWED]" in result.stdout
    assert "[OUTPUT] hi" in result.stdout


def test_run_subcommand_denied_path(monkeypatch):
    monkeypatch.setattr(cli, "_post", lambda p, j, timeout: _FakeResp(403, {"detail": {"decision": "deny"}}))
    result = runner.invoke(cli.app, ["run", "curl", "https://x.com"])
    assert result.exit_code == 1
    assert "[DENIED]" in result.stdout


def test_backcompat_bare_invocation_routes_to_run(monkeypatch):
    # Verify main()'s argv rewrite: `agentguard-run echo hi` must work.
    responses = iter([
        _FakeResp(200, {"decision": "allow", "limits": {}}),
        _FakeResp(200, {
            "success": True, "stdout": "hi\n", "stderr": "",
            "exit_code": 0, "execution_time_ms": 5.0, "sandbox": "docker-alpine",
        }),
    ])
    monkeypatch.setattr(cli, "_post", lambda p, j, timeout: next(responses))
    monkeypatch.setattr(sys, "argv", ["agentguard-run", "echo", "hi"])
    import pytest

    with pytest.raises(SystemExit) as excinfo:
        cli.main()
    assert excinfo.value.code == 0
