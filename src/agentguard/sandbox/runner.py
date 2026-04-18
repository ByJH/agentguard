import time
from pathlib import Path

import requests

import docker
from agentguard.api.schemas import SandboxResult, ToolCall

SANDBOX_IMAGE = "alpine:3.20"
SANDBOX_LABEL = "docker-alpine"
SANDBOX_TIMEOUT_SECONDS = 2.0
MAX_OUTPUT_BYTES = 65536

_CONTAINER_DEFAULTS = {
    "image": SANDBOX_IMAGE,
    "network_disabled": True,
    "read_only": True,
    "cap_drop": ["ALL"],
    "security_opt": ["no-new-privileges"],
    "tmpfs": {"/tmp": "rw,noexec,nosuid,size=64m"},
    "mem_limit": "256m",
    "cpu_period": 100000,
    "cpu_quota": 50000,
    "pids_limit": 200,
    # detach + manual lifecycle is required so we can enforce a wall-clock timeout
    # and cap the captured stdout/stderr. The plain `containers.run` path cannot
    # do either of those.
    "detach": True,
}


def _resolve_work_dir() -> Path | None:
    container_path = Path("/app/tmp-work")
    if container_path.exists():
        return container_path
    host_path = Path.cwd() / "tmp-work"
    return host_path if host_path.exists() else None


def _truncate(data: bytes | None) -> str:
    if not data:
        return ""
    if len(data) > MAX_OUTPUT_BYTES:
        data = data[:MAX_OUTPUT_BYTES]
    return data.decode("utf-8", errors="replace")


def run_in_sandbox(call: ToolCall, client: "docker.DockerClient") -> SandboxResult:
    cmd_str = " ".join(call.args)
    if not cmd_str:
        raise ValueError("no command provided")

    config = dict(_CONTAINER_DEFAULTS)
    config["command"] = ["sh", "-c", cmd_str]

    work_dir = _resolve_work_dir()
    if work_dir is not None:
        config["volumes"] = {str(work_dir): {"bind": "/work", "mode": "ro"}}

    container = client.containers.create(**config)
    start = time.time()
    timed_out = False
    try:
        container.start()
        try:
            result = container.wait(timeout=SANDBOX_TIMEOUT_SECONDS)
            exit_code = int(result.get("StatusCode", 1))
        except (requests.exceptions.ReadTimeout, requests.exceptions.ConnectionError):
            try:
                container.kill()
            except docker.errors.APIError:
                pass  # container might already be gone
            timed_out = True
            exit_code = -1

        stdout = _truncate(container.logs(stdout=True, stderr=False))
        stderr = _truncate(container.logs(stdout=False, stderr=True))
    finally:
        try:
            container.remove(force=True)
        except docker.errors.APIError:
            pass

    elapsed = (time.time() - start) * 1000

    if timed_out:
        stderr = (stderr + f"\n[timeout] exceeded {int(SANDBOX_TIMEOUT_SECONDS * 1000)}ms").lstrip("\n")

    return SandboxResult(
        success=(not timed_out and exit_code == 0),
        stdout=stdout,
        stderr=stderr,
        exit_code=exit_code,
        execution_time_ms=round(elapsed, 2),
        sandbox=SANDBOX_LABEL,
    )
