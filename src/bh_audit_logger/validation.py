"""
Event validation utilities.

Provides both minimal always-on validation and optional full JSON schema
validation (requires the [jsonschema] extra).
"""

from __future__ import annotations

import re
from typing import Any


class ValidationError(Exception):
    """Raised when an audit event fails validation."""


_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)

_ISO_DATETIME = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}")

_REQUIRED_TOP_LEVEL_KEYS = {
    "schema_version",
    "event_id",
    "timestamp",
    "service",
    "actor",
    "action",
    "resource",
    "outcome",
}

_SUPPORTED_SCHEMA_VERSIONS = frozenset({"1.0", "1.1", "2.0"})


def validate_event_minimal(event: dict[str, Any]) -> None:
    """Perform minimal validation on an audit event.

    Checks:
    - All required top-level keys are present
    - schema_version is a supported version
    - event_id is a valid UUID (8-4-4-4-12 format)
    - timestamp looks like ISO 8601
    - Nested required fields: service.name, actor.subject_id,
      actor.subject_type, outcome.status
    - (RFC 0001 §6) actor.subject_type == "agent" requires a delegation block
    - (RFC 0001 §6) delegation.chain_depth >= 2 ↔ parent_agent_session_id must
      be present (both directions enforced)
    - (RFC 0001 §6) action.type == "OVERRIDE" requires actor.subject_type ==
      "human", resource.type == "AgentSession", and no delegation block

    Raises:
        ValidationError: If the event fails validation.
    """
    missing = _REQUIRED_TOP_LEVEL_KEYS - set(event.keys())
    if missing:
        raise ValidationError(f"Missing required keys: {sorted(missing)}")

    sv = event["schema_version"]
    if sv not in _SUPPORTED_SCHEMA_VERSIONS:
        raise ValidationError(
            f"Unsupported schema_version: {sv!r}"
            f" (expected one of {sorted(_SUPPORTED_SCHEMA_VERSIONS)})"
        )

    event_id = event["event_id"]
    if not isinstance(event_id, str) or not _UUID_RE.match(event_id):
        raise ValidationError(f"event_id is not a valid UUID: {event_id!r}")

    timestamp = event["timestamp"]
    if not isinstance(timestamp, str) or not _ISO_DATETIME.match(timestamp):
        raise ValidationError(f"timestamp does not look like ISO 8601: {timestamp!r}")

    service = event.get("service", {})
    if not isinstance(service, dict) or not service.get("name"):
        raise ValidationError("service.name is required and must be non-empty")

    actor = event.get("actor", {})
    if not isinstance(actor, dict):
        raise ValidationError("actor must be a dict")
    if not actor.get("subject_id"):
        raise ValidationError("actor.subject_id is required and must be non-empty")
    if not actor.get("subject_type"):
        raise ValidationError("actor.subject_type is required and must be non-empty")

    outcome = event.get("outcome", {})
    if not isinstance(outcome, dict) or not outcome.get("status"):
        raise ValidationError("outcome.status is required and must be non-empty")

    if outcome["status"] == "FAILURE":
        if not outcome.get("error_type"):
            raise ValidationError("outcome.error_type is required when outcome.status is FAILURE")
        if not outcome.get("error_message"):
            raise ValidationError(
                "outcome.error_message is required when outcome.status is FAILURE"
            )

    if outcome["status"] == "DENIED":
        if not outcome.get("error_type"):
            raise ValidationError("outcome.error_type is required when outcome.status is DENIED")

    # RFC 0001 §6 conditional rules. Trigger fields cannot appear in valid
    # v1.x events, so these run for every event without a version gate.
    delegation = event.get("delegation")

    if actor.get("subject_type") == "agent" and delegation is None:
        raise ValidationError("delegation is required when actor.subject_type is agent")

    if delegation is not None:
        if not isinstance(delegation, dict):
            raise ValidationError("delegation must be a dict")
        chain_depth = delegation.get("chain_depth")
        has_parent = "parent_agent_session_id" in delegation
        _is_integral = (
            isinstance(chain_depth, (int, float))
            and not isinstance(chain_depth, bool)
            and float(chain_depth) == int(chain_depth)
        )
        deep = _is_integral and chain_depth >= 2
        if deep and not has_parent:
            raise ValidationError(
                "delegation.parent_agent_session_id is required when chain_depth >= 2"
            )
        if has_parent and not deep:
            raise ValidationError(
                "delegation.chain_depth >= 2 is required when parent_agent_session_id is present"
            )

        acting = delegation.get("acting", {})
        if isinstance(acting, dict):
            agent_block = acting.get("agent")
            if isinstance(agent_block, dict):
                _AGENT_ALLOWED_KEYS = {
                    "interface",
                    "vendor",
                    "model_family",
                    "model_version",
                    "harness",
                    "harness_version",
                }
                unknown = set(agent_block) - _AGENT_ALLOWED_KEYS
                if unknown:
                    raise ValidationError(
                        f"delegation.acting.agent contains unknown key(s): {sorted(unknown)}"
                    )
                for k, v in agent_block.items():
                    if not isinstance(v, str):
                        raise ValidationError(
                            f"delegation.acting.agent.{k} must be a str, got {type(v).__name__!r}"
                        )
                    if len(v) > 128:
                        raise ValidationError(
                            f"delegation.acting.agent.{k} exceeds 128 chars (got {len(v)})"
                        )

    action = event.get("action", {})
    if isinstance(action, dict) and action.get("type") == "OVERRIDE":
        if actor.get("subject_type") != "human":
            raise ValidationError("actor.subject_type must be human when action.type is OVERRIDE")
        resource = event.get("resource", {})
        if not isinstance(resource, dict) or resource.get("type") != "AgentSession":
            raise ValidationError("resource.type must be AgentSession when action.type is OVERRIDE")
        if not resource.get("id"):
            raise ValidationError("resource.id is required when action.type is OVERRIDE")
        if delegation is not None:
            raise ValidationError("delegation must be absent when action.type is OVERRIDE")


def validate_event(event: dict[str, Any]) -> None:
    """Validate an audit event against the vendored schema matching the event's schema_version.

    Loads the schema for the event's ``schema_version`` when it is one of
    ``{"1.0", "1.1", "2.0"}``; unknown versions fall back to the default (v2.0).

    Requires the ``jsonschema`` package
    (install with ``pip install bh-audit-logger[jsonschema]``).

    Raises:
        ValidationError: If the event fails validation.
        ImportError: If the jsonschema package is not installed.
    """
    try:
        import jsonschema
    except ImportError as exc:
        raise ImportError(
            "jsonschema is required for full schema validation. "
            "Install with: pip install bh-audit-logger[jsonschema]"
        ) from exc

    from bh_audit_logger.schema import load_schema

    _KNOWN_VERSIONS = {"1.0", "1.1", "2.0"}
    sv = event.get("schema_version")
    schema = load_schema(sv) if sv in _KNOWN_VERSIONS else load_schema()
    try:
        jsonschema.validate(
            instance=event,
            schema=schema,
            format_checker=jsonschema.FormatChecker(),
        )
    except jsonschema.ValidationError as exc:
        raise ValidationError(str(exc.message)) from exc
