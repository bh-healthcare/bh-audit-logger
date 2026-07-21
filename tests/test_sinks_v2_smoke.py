"""
Smoke tests: v2.0 delegation-carrying events round-trip through each sink
with the nested delegation object surviving intact.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from bh_audit_logger import JsonlFileSink
from bh_audit_logger.sinks.ledger import LedgerSink

TABLE_NAME = "test_audit_events_v2"
REGION = "us-east-1"


def _delegation_event() -> dict[str, Any]:
    """Return a minimal valid v2.0 event with a full delegation block."""
    return {
        "schema_version": "2.0",
        "event_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeee1",
        "timestamp": "2026-07-13T12:00:00.000Z",
        "service": {"name": "test-service", "environment": "test"},
        "actor": {"subject_id": "agent_1", "subject_type": "agent"},
        "action": {"type": "READ"},
        "resource": {"type": "Patient", "id": "p1"},
        "outcome": {"status": "SUCCESS"},
        "delegation": {
            "acting": {
                "subject_id": "agent_1",
                "subject_type": "agent",
                "agent": {"interface": "mcp"},
            },
            "authorizing": {"subject_id": "clin_9", "subject_type": "human"},
            "delegation_type": "supervised",
            "agent_session_id": "agsess_1",
        },
    }


# ------------------------------------------------------------------
# JsonlFileSink
# ------------------------------------------------------------------


def test_jsonl_sink_delegation_roundtrip(tmp_path: Path) -> None:
    event = _delegation_event()
    path = tmp_path / "audit.jsonl"
    with JsonlFileSink(path) as sink:
        sink.emit(event)

    line = path.read_text().strip()
    stored = json.loads(line)
    assert stored["delegation"]["agent_session_id"] == "agsess_1"
    assert stored["delegation"]["acting"]["agent"]["interface"] == "mcp"
    assert stored["delegation"]["authorizing"]["subject_id"] == "clin_9"


# ------------------------------------------------------------------
# LedgerSink
# ------------------------------------------------------------------


def test_ledger_sink_delegation_roundtrip(tmp_path: Path) -> None:
    event = _delegation_event()
    path = tmp_path / "audit.jsonl"
    with LedgerSink(path) as sink:
        sink.emit(event)

    line = path.read_text().strip()
    stored = json.loads(line)
    assert stored["delegation"]["agent_session_id"] == "agsess_1"
    assert "integrity" in stored
    assert "event_hash" in stored["integrity"]
    assert "hash_alg" in stored["integrity"]


# ------------------------------------------------------------------
# DynamoDBSink
# ------------------------------------------------------------------


@pytest.fixture
def _aws_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Provide dummy AWS credentials for moto."""
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_SECURITY_TOKEN", "testing")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", REGION)


def test_dynamodb_sink_delegation_roundtrip(_aws_env: None) -> None:
    pytest.importorskip("boto3")
    pytest.importorskip("moto")

    from moto import mock_aws

    from bh_audit_logger.sinks.dynamodb import DynamoDBSink

    event = _delegation_event()
    with mock_aws():
        sink = DynamoDBSink(table_name=TABLE_NAME, region=REGION, create_table=True)
        sink.emit(event)

        results = sink.query_by_actor("agent_1")

    assert len(results) == 1
    stored = results[0]
    assert stored["delegation"]["agent_session_id"] == "agsess_1"
    assert stored["delegation"]["acting"]["agent"]["interface"] == "mcp"
    assert stored["delegation"]["authorizing"]["subject_id"] == "clin_9"
