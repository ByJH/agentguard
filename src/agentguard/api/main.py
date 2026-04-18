import logging
import time

from fastapi import FastAPI, HTTPException

import docker
from agentguard.api import metrics as metrics_module
from agentguard.api.logging import configure_logging
from agentguard.api.schemas import (
    HealthResponse,
    MetricsResponse,
    PolicyAllowResponse,
    PolicyDecision,
    RootResponse,
    SandboxResult,
    ToolCall,
)
from agentguard.policy.engine import decide
from agentguard.sandbox.runner import run_in_sandbox

configure_logging()
log = logging.getLogger("agentguard.api")

app = FastAPI(title="AgentGuard Policy API", version="0.1.0")

try:
    docker_client = docker.from_env()
except docker.errors.DockerException as e:
    docker_client = None
    log.warning("docker client init failed: %s", e)


@app.get("/", response_model=RootResponse)
def root():
    return {"service": "AgentGuard", "status": "running", "version": "0.1.0"}


@app.get("/health", response_model=HealthResponse)
def health():
    return {"ok": True, "checks": {"api": "up", "policy_engine": "loaded"}}


def _deny_detail(decision: PolicyDecision) -> dict:
    detail: dict = {"decision": "deny", "reason": decision.reason}
    if decision.policy:
        detail["policy"] = decision.policy
    if decision.allowed:
        detail["allowed"] = decision.allowed
    if decision.tool is not None:
        detail["tool"] = decision.tool
    return detail


@app.post("/policy/check", response_model=PolicyAllowResponse)
def policy_check(call: ToolCall):
    start = time.time()
    decision = decide(call)
    latency_ms = (time.time() - start) * 1000
    metrics_module.record_policy_check(latency_ms)

    log_extra = {
        "event": "policy_check",
        "tool": call.tool,
        "args_len": len(call.args),
        "decision": decision.decision,
        "latency_ms": round(latency_ms, 2),
    }
    if decision.decision != "allow":
        log_extra["reason"] = decision.reason
    log.info("policy_check", extra=log_extra)

    if decision.decision == "allow":
        return {"decision": "allow", "limits": decision.limits}
    raise HTTPException(status_code=403, detail=_deny_detail(decision))


@app.post("/sandbox/run", response_model=SandboxResult)
def sandbox_run(call: ToolCall):
    if docker_client is None:
        raise HTTPException(status_code=503, detail={"error": "Docker client not available"})
    if call.tool != "shell":
        raise HTTPException(
            status_code=400,
            detail={"error": "Only 'shell' tool is supported for sandbox execution"},
        )

    start = time.time()
    try:
        result = run_in_sandbox(call, docker_client)
    except ValueError as e:
        raise HTTPException(status_code=400, detail={"error": str(e)}) from e
    except docker.errors.DockerException as e:
        elapsed = (time.time() - start) * 1000
        metrics_module.record_sandbox_run(elapsed)
        log.exception(
            "sandbox_run failed",
            extra={
                "event": "sandbox_run",
                "tool": call.tool,
                "args_len": len(call.args),
                "exit_code": -1,
                "latency_ms": round(elapsed, 2),
            },
        )
        raise HTTPException(
            status_code=500,
            detail={
                "error": "Sandbox execution failed",
                "message": str(e),
                "execution_time_ms": round(elapsed, 2),
            },
        ) from e

    metrics_module.record_sandbox_run(result.execution_time_ms)
    log.info(
        "sandbox_run",
        extra={
            "event": "sandbox_run",
            "tool": call.tool,
            "args_len": len(call.args),
            "exit_code": result.exit_code,
            "latency_ms": result.execution_time_ms,
        },
    )
    return result


@app.get("/metrics", response_model=MetricsResponse)
def get_metrics():
    return metrics_module.get_metrics()
