from typing import Literal

from pydantic import BaseModel, Field


class ToolCall(BaseModel):
    tool: str = Field(..., examples=["shell", "http", "file"])
    args: list[str] = Field(default_factory=list)
    intent: str | None = None
    allow_network: bool = False


class PolicyDecision(BaseModel):
    decision: str
    reason: str | None = None
    policy: str | None = None
    allowed: list[str] | None = None
    tool: str | None = None
    limits: dict | None = None


class PolicyAllowResponse(BaseModel):
    decision: Literal["allow"]
    limits: dict


class SandboxResult(BaseModel):
    success: bool
    stdout: str
    stderr: str
    exit_code: int
    execution_time_ms: float
    sandbox: str


class HealthResponse(BaseModel):
    ok: bool
    checks: dict[str, str]


class RootResponse(BaseModel):
    service: str
    status: str
    version: str


class EndpointStats(BaseModel):
    count: int
    min_ms: float | None
    max_ms: float | None
    mean_ms: float | None
    p95_ms: float | None


class MetricsResponse(BaseModel):
    policy_check: EndpointStats
    sandbox_run: EndpointStats
    target_p95_ms: int
    meets_target: dict[str, bool]
