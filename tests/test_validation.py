"""
Tests for validate_event_minimal() with v2.0 schema rules.

Covers RFC 0001 §6 conditional validation rules introduced in schema v2.0:
- agent actor requires delegation block
- delegation.chain_depth >= 2 ↔ parent_agent_session_id co-presence
- OVERRIDE action requires human actor + AgentSession resource + no delegation
"""

from __future__ import annotations

import pytest

from bh_audit_logger.validation import ValidationError, validate_event_minimal


class TestValidateMinimalV2:
    def _v2_event(self, **overrides):
        event = {
            "schema_version": "2.0",
            "event_id": "11111111-2222-3333-4444-555555555555",
            "timestamp": "2026-07-13T12:00:00+00:00",
            "service": {"name": "svc"},
            "actor": {"subject_id": "u1", "subject_type": "human"},
            "action": {"type": "READ"},
            "resource": {"type": "Patient", "id": "p1"},
            "outcome": {"status": "SUCCESS"},
        }
        event.update(overrides)
        return event

    def _delegation(self, **overrides):
        d = {
            "acting": {
                "subject_id": "agent_1",
                "subject_type": "agent",
                "agent": {"interface": "mcp"},
            },
            "authorizing": {"subject_id": "u1", "subject_type": "human"},
            "delegation_type": "supervised",
            "agent_session_id": "agsess_1",
        }
        d.update(overrides)
        return d

    def test_2_0_is_supported_version(self):
        validate_event_minimal(self._v2_event())  # no raise

    def test_agent_actor_without_delegation_rejected(self):
        event = self._v2_event(actor={"subject_id": "agent_1", "subject_type": "agent"})
        with pytest.raises(ValidationError, match="delegation"):
            validate_event_minimal(event)

    def test_agent_actor_with_delegation_accepted(self):
        event = self._v2_event(
            actor={"subject_id": "agent_1", "subject_type": "agent"},
            delegation=self._delegation(),
        )
        validate_event_minimal(event)

    def test_chain_depth_2_requires_parent(self):
        event = self._v2_event(
            actor={"subject_id": "agent_1", "subject_type": "agent"},
            delegation=self._delegation(chain_depth=2),
        )
        with pytest.raises(ValidationError, match="parent_agent_session_id"):
            validate_event_minimal(event)

    def test_parent_requires_chain_depth_2(self):
        event = self._v2_event(
            actor={"subject_id": "agent_1", "subject_type": "agent"},
            delegation=self._delegation(chain_depth=1, parent_agent_session_id="agsess_0"),
        )
        with pytest.raises(ValidationError, match="chain_depth"):
            validate_event_minimal(event)

    def test_override_requires_human_and_agent_session(self):
        ok = self._v2_event(
            action={"type": "OVERRIDE"},
            resource={"type": "AgentSession", "id": "agsess_1"},
        )
        validate_event_minimal(ok)

        with pytest.raises(ValidationError, match="human"):
            validate_event_minimal(
                self._v2_event(
                    action={"type": "OVERRIDE"},
                    actor={"subject_id": "s1", "subject_type": "service"},
                    resource={"type": "AgentSession", "id": "agsess_1"},
                )
            )
        with pytest.raises(ValidationError, match="AgentSession"):
            validate_event_minimal(
                self._v2_event(
                    action={"type": "OVERRIDE"}, resource={"type": "Patient", "id": "p1"}
                )
            )
        with pytest.raises(ValidationError, match="delegation"):
            validate_event_minimal(
                self._v2_event(
                    action={"type": "OVERRIDE"},
                    resource={"type": "AgentSession", "id": "agsess_1"},
                    delegation=self._delegation(),
                )
            )


class TestValidateMinimalV2AgentDescriptor:
    """FIX C: delegation.acting.agent descriptor hygiene on the raw audit() path."""

    def _agent_event(self, **agent_overrides):
        agent = {"interface": "mcp", **agent_overrides}
        return {
            "schema_version": "2.0",
            "event_id": "11111111-2222-3333-4444-555555555555",
            "timestamp": "2026-07-13T12:00:00+00:00",
            "service": {"name": "svc"},
            "actor": {"subject_id": "agent_cred_009", "subject_type": "agent"},
            "action": {"type": "READ"},
            "resource": {"type": "Patient", "id": "p1"},
            "outcome": {"status": "SUCCESS"},
            "delegation": {
                "acting": {
                    "subject_id": "agent_inst_1",
                    "subject_type": "agent",
                    "agent": agent,
                },
                "authorizing": {"subject_id": "u1", "subject_type": "human"},
                "delegation_type": "supervised",
                "agent_session_id": "agsess_1",
            },
        }

    def test_unknown_descriptor_key_rejected(self):
        event = self._agent_event(prompt="<PHI here>")
        with pytest.raises(ValidationError, match="unknown key"):
            validate_event_minimal(event)

    def test_over_length_value_rejected(self):
        event = self._agent_event(vendor="x" * 129)
        with pytest.raises(ValidationError, match="exceeds 128 chars"):
            validate_event_minimal(event)

    def test_valid_descriptor_passes(self):
        event = self._agent_event(vendor="acme", model_family="m1")
        validate_event_minimal(event)  # must not raise


class TestValidateMinimalChainDepthFloat:
    """FIX D: integral floats (e.g. 2.0) accepted; booleans rejected."""

    def _base_event(self, chain_depth, *, include_parent: bool = True):
        delegation: dict = {
            "acting": {
                "subject_id": "agent_1",
                "subject_type": "agent",
                "agent": {"interface": "mcp"},
            },
            "authorizing": {"subject_id": "u1", "subject_type": "human"},
            "delegation_type": "supervised",
            "agent_session_id": "agsess_1",
            "chain_depth": chain_depth,
        }
        if include_parent:
            delegation["parent_agent_session_id"] = "agsess_0"
        return {
            "schema_version": "2.0",
            "event_id": "11111111-2222-3333-4444-555555555555",
            "timestamp": "2026-07-13T12:00:00+00:00",
            "service": {"name": "svc"},
            "actor": {"subject_id": "agent_1", "subject_type": "agent"},
            "action": {"type": "READ"},
            "resource": {"type": "Patient", "id": "p1"},
            "outcome": {"status": "SUCCESS"},
            "delegation": delegation,
        }

    def test_chain_depth_float_2_with_parent_passes(self):
        # 2.0 is JSON-integral float; schema accepts it, minimal validator must too
        validate_event_minimal(self._base_event(2.0, include_parent=True))

    def test_bool_true_plus_parent_raises(self):
        # bool is excluded — True is not treated as depth 1
        with pytest.raises(ValidationError):
            validate_event_minimal(self._base_event(True, include_parent=True))


class TestValidateEvent:
    """Tests for validate_event() version-aware schema loading."""

    def _base_event(self, schema_version: str, **overrides):
        event = {
            "schema_version": schema_version,
            "event_id": "11111111-2222-3333-4444-555555555555",
            "timestamp": "2026-07-13T12:00:00+00:00",
            "service": {"name": "svc"},
            "actor": {"subject_id": "u1", "subject_type": "human"},
            "action": {"type": "READ"},
            "resource": {"type": "Patient", "id": "p1"},
            "outcome": {"status": "SUCCESS"},
        }
        event.update(overrides)
        return event

    def test_valid_pinned_1_1_event_passes(self):
        """A valid 1.1 event must pass validate_event() using the 1.1 schema."""
        pytest.importorskip("jsonschema")
        from bh_audit_logger.validation import validate_event

        validate_event(self._base_event("1.1"))  # must not raise

    def test_valid_2_0_event_passes(self):
        """A valid 2.0 event must pass validate_event() using the 2.0 schema."""
        pytest.importorskip("jsonschema")
        from bh_audit_logger.validation import validate_event

        validate_event(self._base_event("2.0"))  # must not raise

    def test_unsupported_version_falls_back_to_default_schema(self):
        """Unknown schema_version falls back to 2.0 schema and fails const check."""
        pytest.importorskip("jsonschema")
        from bh_audit_logger.validation import ValidationError, validate_event

        event = self._base_event("9.9")
        with pytest.raises(ValidationError):
            validate_event(event)

    def test_bad_datetime_format_fails_schema(self):
        """FIX E: format-nongpl FormatChecker rejects invalid date-time values."""
        pytest.importorskip("jsonschema")
        from bh_audit_logger.validation import ValidationError, validate_event

        event = self._base_event("2.0", timestamp="2026-13-45T99:99:99Z")
        with pytest.raises(ValidationError):
            validate_event(event)
