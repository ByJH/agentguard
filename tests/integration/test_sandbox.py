import pytest

from agentguard.api.schemas import ToolCall
from agentguard.sandbox.runner import run_in_sandbox

pytestmark = pytest.mark.docker


def test_echo_runs_and_returns_stdout(docker_client):
    result = run_in_sandbox(ToolCall(tool="shell", args=["echo", "hi"]), docker_client)
    assert result.success is True
    assert "hi" in result.stdout
    assert result.exit_code == 0
    assert result.sandbox == "docker-alpine"


def test_network_is_blocked(docker_client):
    # The sandbox must refuse network traffic regardless of the command.
    # ping exits non-zero when --network none is active.
    result = run_in_sandbox(
        ToolCall(tool="shell", args=["ping", "-c", "1", "-W", "1", "8.8.8.8"]),
        docker_client,
    )
    assert result.success is False
    assert result.exit_code != 0


def test_rootfs_is_read_only(docker_client):
    # Writing outside /tmp should fail; the runner returns the container's
    # stderr/exit_code rather than raising.
    result = run_in_sandbox(
        ToolCall(tool="shell", args=["sh", "-c", "echo x > /etc/evil"]),
        docker_client,
    )
    assert result.success is False
    assert result.exit_code != 0


def test_empty_args_raises_value_error(docker_client):
    with pytest.raises(ValueError):
        run_in_sandbox(ToolCall(tool="shell", args=[]), docker_client)


def test_sandbox_timeout_is_enforced(docker_client):
    # The allow response advertises timeout_ms=2000; this test proves the
    # runner actually kills a long-running container and returns a failed
    # result rather than hanging. The runner wraps args in sh -c, so `sleep 10`
    # as a single joined string is what the shell sees.
    result = run_in_sandbox(
        ToolCall(tool="shell", args=["sleep", "10"]),
        docker_client,
    )
    assert result.success is False
    assert result.exit_code == -1
    assert "timeout" in result.stderr
    # Wall-clock must be well under the full 10 seconds; allow generous headroom
    # for Docker setup but still below 6 seconds to catch a regression.
    assert result.execution_time_ms < 6000


def test_sandbox_output_is_truncated(docker_client):
    # MAX_OUTPUT_BYTES = 65536. Generate a larger payload from BusyBox tools and
    # assert the cap lands on the return side.
    result = run_in_sandbox(
        ToolCall(tool="shell", args=["yes", "A"]),
        docker_client,
    )
    assert len(result.stdout.encode("utf-8")) <= 65536
