import io
import json
import logging

from agentguard.api.logging import JsonFormatter, configure_logging


def test_formatter_emits_json_with_core_fields():
    rec = logging.LogRecord(
        name="agentguard.api", level=logging.INFO, pathname=__file__, lineno=1,
        msg="policy_check", args=(), exc_info=None,
    )
    line = JsonFormatter().format(rec)
    obj = json.loads(line)
    assert obj["level"] == "INFO"
    assert obj["logger"] == "agentguard.api"
    assert obj["message"] == "policy_check"
    assert "ts" in obj


def test_formatter_includes_extra_fields():
    rec = logging.LogRecord(
        name="agentguard.api", level=logging.INFO, pathname=__file__, lineno=1,
        msg="sandbox_run", args=(), exc_info=None,
    )
    rec.event = "sandbox_run"
    rec.tool = "shell"
    rec.exit_code = 0
    rec.latency_ms = 12.3
    obj = json.loads(JsonFormatter().format(rec))
    assert obj["event"] == "sandbox_run"
    assert obj["tool"] == "shell"
    assert obj["exit_code"] == 0
    assert obj["latency_ms"] == 12.3


def test_configure_logging_is_idempotent():
    configure_logging()
    before = len(logging.getLogger("agentguard").handlers)
    configure_logging()
    after = len(logging.getLogger("agentguard").handlers)
    assert before == after


def test_configure_logging_writes_json(monkeypatch, capsys):
    buf = io.StringIO()
    logger = logging.getLogger("agentguard")
    # swap the existing handler's stream so we capture without re-adding
    configure_logging()
    handler = logger.handlers[0]
    old_stream = handler.stream
    handler.stream = buf
    try:
        logger.info("hello", extra={"event": "test", "n": 1})
    finally:
        handler.stream = old_stream
    line = buf.getvalue().strip().splitlines()[-1]
    obj = json.loads(line)
    assert obj["message"] == "hello"
    assert obj["event"] == "test"
    assert obj["n"] == 1
