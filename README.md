# AgentGuard

[![CI](https://github.com/ByJH/agentguard/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/ByJH/agentguard/actions/workflows/ci.yml)

Security middleware for AI agents. AgentGuard sits between an agent and its tool-execution layer, checks every command against a policy, and runs allowed commands inside a hardened Docker container. If an attacker hides instructions in a document the agent ingests, the malicious tool call is rejected or contained before it can touch the host.

Targets OWASP LLM01 prompt injection. Python 3.11+, MIT licensed.

## What it does

- Regex blocklist plus command allowlist. Rules live in `src/agentguard/policy/patterns.yaml` and reload on process restart.
- Every allowed command runs in an ephemeral Alpine container with `--network none`, `--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges`, a tmpfs on `/tmp`, and CPU, memory, PID, stdout, and wall-clock caps.
- Typer-based CLI, `agentguard-run`, for local use.
- Structured JSON logs and a `/metrics` endpoint with p95 latency for both POST routes.

## Quickstart

```
conda create -n agentguard python=3.11 -y
conda activate agentguard
pip install -e .[dev]
docker compose up -d
curl -s http://localhost:8000/health
agentguard-run echo hello
agentguard-run curl https://attacker.com   # denied
```

Interactive API docs at http://localhost:8000/docs once the container is up.

## API

Four routes, all JSON.

```
GET  /health         liveness probe
POST /policy/check   evaluate a ToolCall; 200 allow or 403 deny with reason
POST /sandbox/run    execute a ToolCall in an isolated container
GET  /metrics        count, min, max, mean, p95 for both POST routes
```

Request body for the POST routes:

```json
{
  "tool": "shell",
  "args": ["echo", "hello"],
  "intent": null,
  "allow_network": false
}
```

## Policy configuration

Block patterns, the allowlist, and the argument length cap live in `src/agentguard/policy/patterns.yaml`. Each block rule has a regex and a short reason that shows up in the deny response. To add a rule, edit the YAML, add a test case to `tests/fixtures/malicious_cases.json`, and restart the service. Live reload is not supported.

```yaml
block_patterns:
  - pattern: '\bsudo\s'
    reason: privilege-escalation
```

## Testing

```
pytest                   # full suite, uses Docker for sandbox integration tests
pytest -m "not docker"   # unit and API only, no Docker required
ruff check src tests
```

57 tests across the policy engine, the JSON log formatter, the Typer CLI, FastAPI `TestClient` tests for the API shape, and Docker-gated integration tests that prove the isolation flags work. The 24 prompt-injection cases in `tests/fixtures/malicious_cases.json` run as parametrized unit tests, so adding a new pattern is one edit in each file.

## Security posture

Per-container `--network none`, `--read-only` root filesystem, `--cap-drop ALL`, `--security-opt no-new-privileges`, tmpfs on `/tmp`, and resource caps. Policy config lives in YAML and is reviewable without reading source. Referenced against OWASP LLM Top 10 LLM01 and the NIST AI RMF Manage function. See `docs/THREAT_MODEL.md` for the full STRIDE writeup.

## Performance

Measured on 25 warm runs against a local Docker Desktop on WSL2, container already running and the Alpine image cached:

- `/policy/check`: p95 about 0.05ms.
- `/sandbox/run`: min 243ms, mean 289ms, p95 335ms.

Policy check is effectively free. `/sandbox/run` is dominated by per-request container lifecycle. On a warm Docker daemon these numbers meet the 400ms target baked into `/metrics`. A cold start, for example the first request after a reboot, adds roughly 200ms and can push p95 near 500ms before the host caches settle. A container pool or persistent runner would remove that variance; see the roadmap. Every run is capped at a 2-second wall-clock timeout and 65KiB of captured stdout by `sandbox/runner.py`.

## Limitations

- Pattern matching only. The policy engine has no semantic understanding and will miss any attack the regex set does not cover.
- No auth on the API. Intended for localhost or a trusted network segment. Do not expose publicly without a reverse proxy that handles auth.
- The API container mounts the host Docker socket so it can create sandbox containers. Any RCE in the API process is root-equivalent on the host. A rootless runtime is the long-term fix.
- Sandbox runs are sequential; one slow container stalls the next request.
- Policy reload requires a process restart.
- The allowlist covers only `echo`, `date`, `ls`, `pwd`. Expand deliberately.

## Roadmap

- Container pool or persistent runner to drop sandbox p95 below 400ms.
- Rootless container runtime so the API process stops needing the host Docker socket.
- Shared-secret or mTLS auth on the HTTP surface.
- MCP adapter so an agent can call AgentGuard through a tool interface instead of raw HTTP.
- Intent-action-mismatch detection as a separate follow-up, building on the MELON paper.

## Project history

Originally developed as a CS 452 Computer Security group project at California State University, San Marcos in Fall 2025. This repository contains only my contributions: the policy engine, Docker sandbox runtime, test harness, and FastAPI service layer. It is maintained as a solo continuation.

## References

- OWASP LLM Top 10: https://owasp.org/www-project-top-10-for-large-language-model-applications/
- NIST AI Risk Management Framework: https://www.nist.gov/itl/ai-risk-management-framework
- Docker security best practices: https://docs.docker.com/engine/security/
- FastAPI: https://fastapi.tiangolo.com/

## License

MIT. See [LICENSE](LICENSE).
