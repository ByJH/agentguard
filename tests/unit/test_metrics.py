from agentguard.api.metrics import calculate_p95, calculate_stats


def test_p95_of_sorted_run():
    # 1..100: p95 should be the 96th value (index 95)
    vals = list(range(1, 101))
    assert calculate_p95(vals) == 96.0


def test_p95_empty():
    assert calculate_p95([]) is None


def test_stats_single_sample():
    stats = calculate_stats([42.0])
    assert stats == {"count": 1, "min_ms": 42.0, "max_ms": 42.0, "mean_ms": 42.0, "p95_ms": 42.0}


def test_stats_empty():
    stats = calculate_stats([])
    assert stats["count"] == 0
    assert stats["min_ms"] is None
    assert stats["max_ms"] is None
    assert stats["mean_ms"] is None
    assert stats["p95_ms"] is None


def test_stats_round_trip():
    vals = [1.0, 2.0, 3.0, 4.0, 5.0]
    stats = calculate_stats(vals)
    assert stats["count"] == 5
    assert stats["min_ms"] == 1.0
    assert stats["max_ms"] == 5.0
    assert stats["mean_ms"] == 3.0
