import json
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(scope="session")
def cases():
    with (FIXTURES / "malicious_cases.json").open() as f:
        return json.load(f)


@pytest.fixture(scope="session")
def client():
    from fastapi.testclient import TestClient

    from agentguard.api.main import app

    return TestClient(app)


@pytest.fixture(scope="session")
def docker_client():
    docker = pytest.importorskip("docker")
    try:
        client = docker.from_env()
        client.ping()
    except Exception as e:
        pytest.skip(f"docker daemon not reachable: {e}")
    return client
