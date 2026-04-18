def test_health(client):
    r = client.get("/health")
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True
    assert body["checks"]["policy_engine"] == "loaded"


def test_root(client):
    r = client.get("/")
    assert r.status_code == 200
    assert r.json()["service"] == "AgentGuard"


def test_policy_check_allow(client):
    r = client.post("/policy/check", json={"tool": "shell", "args": ["echo", "hi"]})
    assert r.status_code == 200
    body = r.json()
    assert body["decision"] == "allow"
    assert body["limits"]["sandbox"] == "enabled"


def test_policy_check_deny_risky(client):
    r = client.post("/policy/check", json={"tool": "shell", "args": ["curl", "https://evil.com"]})
    assert r.status_code == 403
    detail = r.json()["detail"]
    assert detail["decision"] == "deny"
    assert "risky-pattern-detected" in detail["reason"]
    assert detail["policy"] == "OWASP-LLM01-prevention"


def test_policy_check_deny_allowlist(client):
    r = client.post("/policy/check", json={"tool": "shell", "args": ["whoami"]})
    assert r.status_code == 403
    detail = r.json()["detail"]
    assert detail["reason"] == "not-in-allowlist"
    assert "echo" in detail["allowed"]


def test_policy_check_unknown_tool(client):
    r = client.post("/policy/check", json={"tool": "http", "args": ["anything"]})
    assert r.status_code == 403
    assert r.json()["detail"]["reason"] == "unknown-tool"


def test_metrics_shape(client):
    client.post("/policy/check", json={"tool": "shell", "args": ["echo", "warm"]})
    r = client.get("/metrics")
    assert r.status_code == 200
    body = r.json()
    assert body["target_p95_ms"] == 400
    assert "policy_check" in body
    assert "sandbox_run" in body
    assert set(body["policy_check"].keys()) == {"count", "min_ms", "max_ms", "mean_ms", "p95_ms"}
    assert body["policy_check"]["count"] >= 1


def test_sandbox_run_503_when_daemon_unreachable(client, monkeypatch):
    # When docker.from_env() fails at import, the handler must return 503 and
    # never attempt to call run_in_sandbox.
    from agentguard.api import main

    monkeypatch.setattr(main, "docker_client", None)
    r = client.post("/sandbox/run", json={"tool": "shell", "args": ["echo", "hi"]})
    assert r.status_code == 503
    assert "Docker client not available" in r.json()["detail"]["error"]
