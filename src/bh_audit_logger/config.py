"""
Configuration for AuditLogger.
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Literal

_log = logging.getLogger("bh.audit.internal")


@dataclass(frozen=True)
class AuditLoggerConfig:
    """Immutable configuration for AuditLogger.

    Frozen after creation to prevent runtime mutation of security settings
    (e.g. ``sanitize_errors``, ``metadata_allowlist``).

    Raises ``ValueError`` at construction if ``service_name`` is empty or
    numeric constraints are violated.

    v2.0 schema supports agent-created events; ``agent_event_downgrade_mode``
    controls handling when emitting to v1.x targets.

    .. warning::
        Setting ``default_actor_type="agent"`` makes plain ``audit()`` calls
        fail minimal validation (agent actor requires a ``delegation`` block).
        Only set it if every call supplies a ``delegation`` block; prefer
        ``audit_agent_action()`` instead.
    """

    service_name: str
    service_environment: str = "unknown"
    service_version: str | None = None
    default_actor_id: str = "unknown"
    default_actor_type: Literal["human", "service", "agent"] = "service"
    metadata_allowlist: frozenset[str] = field(default_factory=frozenset)
    sanitize_errors: bool = True
    error_message_max_len: int = 200
    emit_failure_mode: Literal["silent", "log", "raise"] = "log"
    failure_logger_name: str = "bh.audit.internal"
    max_metadata_value_length: int = 200
    time_source: Callable[[], datetime] = field(default_factory=lambda: lambda: datetime.now(UTC))
    id_factory: Callable[[], str] = field(default_factory=lambda: lambda: str(uuid.uuid4()))
    validate_events: bool = False
    validation_failure_mode: Literal["drop", "log_and_emit", "raise"] = "drop"
    target_schema_version: Literal["1.0", "1.1", "2.0"] = "2.0"
    agent_event_downgrade_mode: Literal["strip", "raise"] = "raise"

    # Integrity chain (v1.0)
    enable_integrity: bool = False
    hash_algorithm: Literal["sha256", "sha384", "sha512"] = "sha256"

    # Telemetry (v1.0) -- off by default, opt-in only
    telemetry_enabled: bool = False
    telemetry_endpoint: str = "https://abt0rxi196.execute-api.us-east-1.amazonaws.com/v1/report"
    telemetry_deployment_id_path: str = "/tmp/bh-audit/"
    telemetry_flush_interval_seconds: float = 300.0
    telemetry_event_flush_threshold: int = 500
    telemetry_log_level: int = logging.WARNING
    telemetry_http_timeout_s: float = 1.5
    telemetry_flush_stale_on_init: bool = True

    def __post_init__(self) -> None:
        if not self.service_name or not self.service_name.strip():
            raise ValueError("service_name must be a non-empty string")
        if self.error_message_max_len < 10:
            raise ValueError(
                f"error_message_max_len must be >= 10, got {self.error_message_max_len}"
            )
        if self.max_metadata_value_length < 1:
            raise ValueError(
                f"max_metadata_value_length must be >= 1, got {self.max_metadata_value_length}"
            )
        if self.telemetry_flush_interval_seconds <= 0:
            raise ValueError(
                "telemetry_flush_interval_seconds must be > 0, "
                f"got {self.telemetry_flush_interval_seconds}"
            )
        if self.telemetry_event_flush_threshold <= 0:
            raise ValueError(
                "telemetry_event_flush_threshold must be > 0, "
                f"got {self.telemetry_event_flush_threshold}"
            )
        if isinstance(self.metadata_allowlist, set):
            object.__setattr__(self, "metadata_allowlist", frozenset(self.metadata_allowlist))
        if self.emit_failure_mode == "silent":
            _log.warning(
                "emit_failure_mode='silent' configured for service '%s'. "
                "Audit failures will be logged at DEBUG level only. "
                "Consider 'log' for production HIPAA deployments.",
                self.service_name,
            )
        if self.validate_events:
            try:
                import jsonschema  # noqa: F401
            except ImportError as exc:
                raise ImportError(
                    "validate_events=True requires jsonschema. "
                    "Install with: pip install bh-audit-logger[jsonschema]"
                ) from exc
