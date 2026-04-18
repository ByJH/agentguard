import statistics
from collections import deque

TARGET_P95_MS = 400

policy_check_latencies: deque[float] = deque(maxlen=1000)
sandbox_run_latencies: deque[float] = deque(maxlen=1000)


def record_policy_check(latency_ms: float) -> None:
    policy_check_latencies.append(latency_ms)


def record_sandbox_run(latency_ms: float) -> None:
    sandbox_run_latencies.append(latency_ms)


def calculate_p95(latencies):
    if not latencies:
        return None
    ordered = sorted(latencies)
    idx = int(len(ordered) * 0.95)
    return round(ordered[idx], 2)


def calculate_stats(latencies) -> dict:
    if not latencies:
        return {"count": 0, "min_ms": None, "max_ms": None, "mean_ms": None, "p95_ms": None}
    return {
        "count": len(latencies),
        "min_ms": round(min(latencies), 2),
        "max_ms": round(max(latencies), 2),
        "mean_ms": round(statistics.mean(latencies), 2),
        "p95_ms": calculate_p95(latencies),
    }


def get_metrics() -> dict:
    policy_stats = calculate_stats(list(policy_check_latencies))
    sandbox_stats = calculate_stats(list(sandbox_run_latencies))
    return {
        "policy_check": policy_stats,
        "sandbox_run": sandbox_stats,
        "target_p95_ms": TARGET_P95_MS,
        "meets_target": {
            "policy_check": policy_stats["p95_ms"] is None or policy_stats["p95_ms"] <= TARGET_P95_MS,
            "sandbox_run": sandbox_stats["p95_ms"] is None or sandbox_stats["p95_ms"] <= TARGET_P95_MS,
        },
    }
