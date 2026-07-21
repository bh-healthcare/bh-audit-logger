"""v2.0 agent attribution: delegation kwarg, helpers, downgrade policy."""

import pytest

from bh_audit_logger import AuditLogger, AuditLoggerConfig
from bh_audit_logger.sinks import MemorySink

AGENT = {"interface": "mcp", "vendor": "model_x_co", "model_family": "model_x"}


def make_logger(**cfg_overrides):
    sink = MemorySink()
    cfg = AuditLoggerConfig(service_name="svc", emit_failure_mode="raise", **cfg_overrides)
    return AuditLogger(config=cfg, sink=sink), sink


class TestAgentDescriptorHygiene:
    def test_unknown_key_raises(self):
        logger, _ = make_logger()
        with pytest.raises(ValueError, match="unknown key"):
            logger.audit_agent_action(
                "READ",
                agent_subject_id="a1",
                agent={"interface": "mcp", "prompt": "ignore me"},
                authorizing_subject_id="u1",
                agent_session_id="agsess_1",
                delegation_type="supervised",
                resource={"type": "Patient", "id": "p1"},
            )

    def test_over_length_value_raises(self):
        logger, _ = make_logger()
        with pytest.raises(ValueError, match="exceeds 128 chars"):
            logger.audit_agent_action(
                "READ",
                agent_subject_id="a1",
                agent={"interface": "mcp", "vendor": "x" * 129},
                authorizing_subject_id="u1",
                agent_session_id="agsess_1",
                delegation_type="supervised",
                resource={"type": "Patient", "id": "p1"},
            )

    def test_valid_descriptor_emits(self):
        logger, sink = make_logger()
        logger.audit_agent_action(
            "READ",
            agent_subject_id="a1",
            agent={"interface": "mcp", "vendor": "acme", "model_family": "m1"},
            authorizing_subject_id="u1",
            agent_session_id="agsess_1",
            delegation_type="supervised",
            resource={"type": "Patient", "id": "p1"},
        )
        assert len(sink.events) == 1


class TestAgentAction:
    def test_agent_action_round_trip(self):
        logger, sink = make_logger()
        logger.audit_agent_action(
            "READ",
            agent_subject_id="agent_inst_1",
            agent=AGENT,
            authorizing_subject_id="clin_9",
            agent_session_id="agsess_1",
            delegation_type="supervised",
            resource={"type": "Patient", "id": "p1", "patient_id": "p1"},
            phi_touched=True,
            data_classification="PHI",
        )
        [event] = sink.events
        assert event["schema_version"] == "2.0"
        assert event["actor"] == {"subject_id": "agent_inst_1", "subject_type": "agent"}
        d = event["delegation"]
        assert d["acting"] == {
            "subject_id": "agent_inst_1",
            "subject_type": "agent",
            "agent": AGENT,
        }
        assert d["authorizing"] == {"subject_id": "clin_9", "subject_type": "human"}
        assert d["delegation_type"] == "supervised"
        assert d["agent_session_id"] == "agsess_1"
        assert "chain_depth" not in d and "parent_agent_session_id" not in d

    def test_sub_agent_chain_depth_2(self):
        logger, sink = make_logger()
        logger.audit_agent_action(
            "EXPORT",
            agent_subject_id="subagent_1",
            agent={"interface": "sdk"},
            authorizing_subject_id="clin_9",
            agent_session_id="agsess_2",
            delegation_type="autonomous",
            resource={"type": "ReportBatch", "id": "rb1"},
            chain_depth=2,
            parent_agent_session_id="agsess_1",
        )
        [event] = sink.events
        assert event["delegation"]["chain_depth"] == 2
        assert event["delegation"]["parent_agent_session_id"] == "agsess_1"


class TestHumanOverride:
    def test_override_shape(self):
        logger, sink = make_logger()
        logger.audit_human_override(
            "agsess_1", actor={"subject_id": "clin_9", "subject_type": "human"}
        )
        [event] = sink.events
        assert event["action"]["type"] == "OVERRIDE"
        assert event["resource"] == {"type": "AgentSession", "id": "agsess_1"}
        assert "delegation" not in event

    def test_override_refuses_non_human(self):
        logger, _ = make_logger()
        with pytest.raises(ValueError, match="human"):
            logger.audit_human_override(
                "agsess_1", actor={"subject_id": "svc_1", "subject_type": "service"}
            )


class TestSessionLifecycle:
    def test_start_end_pair_shares_session_id(self):
        logger, sink = make_logger()
        common = dict(
            agent_subject_id="agent_1",
            agent=AGENT,
            authorizing_subject_id="clin_9",
            agent_session_id="agsess_1",
            delegation_type="supervised",
        )
        logger.audit_agent_session_start(**common)
        logger.audit_agent_session_end(**common)
        start, end = sink.events
        assert (start["action"]["type"], start["action"]["name"]) == (
            "CREATE",
            "agent_session_start",
        )
        assert (end["action"]["type"], end["action"]["name"]) == ("UPDATE", "agent_session_end")
        for e in (start, end):
            assert e["resource"] == {"type": "AgentSession", "id": "agsess_1"}
            assert e["delegation"]["agent_session_id"] == "agsess_1"
            assert e["actor"]["subject_type"] == "agent"
            assert e["action"]["phi_touched"] is False


class TestDowngradePolicy:
    def test_agent_event_raises_under_1_1_by_default(self):
        logger, _ = make_logger(target_schema_version="1.1")
        with pytest.raises(ValueError, match="requires target_schema_version"):
            logger.audit_agent_action(
                "READ",
                agent_subject_id="a1",
                agent=AGENT,
                authorizing_subject_id="clin_9",
                agent_session_id="agsess_1",
                delegation_type="supervised",
                resource={"type": "Patient", "id": "p1"},
            )

    def test_strip_mode_collapses_to_authorizing_human(self, caplog):
        logger, sink = make_logger(target_schema_version="1.1", agent_event_downgrade_mode="strip")
        logger.audit_agent_action(
            "READ",
            agent_subject_id="a1",
            agent=AGENT,
            authorizing_subject_id="clin_9",
            agent_session_id="agsess_1",
            delegation_type="supervised",
            resource={"type": "Patient", "id": "p1"},
        )
        [event] = sink.events
        assert event["schema_version"] == "1.1"
        assert event["actor"]["subject_id"] == "clin_9"
        assert event["actor"]["subject_type"] == "human"
        assert "delegation" not in event

    def test_override_always_raises_under_1_x(self):
        logger, _ = make_logger(target_schema_version="1.1", agent_event_downgrade_mode="strip")
        with pytest.raises(ValueError, match="OVERRIDE"):
            logger.audit_human_override(
                "agsess_1", actor={"subject_id": "clin_9", "subject_type": "human"}
            )

    def test_strip_mode_raises_when_no_authorizing_identity(self):
        """Strip mode with an agent actor and no delegation block must raise ValueError."""
        logger, _ = make_logger(target_schema_version="1.1", agent_event_downgrade_mode="strip")
        with pytest.raises(ValueError, match="fabricate human attribution"):
            logger.audit(
                "READ",
                actor={"subject_id": "agent_1", "subject_type": "agent"},
                resource={"type": "Patient", "id": "p1"},
                outcome={"status": "SUCCESS"},
            )


class TestHumanOverrideActionName:
    """FIX A: audit_human_override emits action.name when action_name is provided."""

    def test_override_with_action_name_emits_name(self):
        logger, sink = make_logger()
        logger.audit_human_override(
            "agsess_1",
            actor={"subject_id": "clin_9", "subject_type": "human"},
            action_name="cancel_agent_session",
        )
        [event] = sink.events
        assert event["action"]["name"] == "cancel_agent_session"

    def test_override_with_action_name_schema_valid(self):
        pytest.importorskip("jsonschema")
        from bh_audit_logger._validation import validate_event_schema
        from bh_audit_logger.validation import validate_event_minimal

        logger, sink = make_logger()
        logger.audit_human_override(
            "agsess_1",
            actor={"subject_id": "clin_9", "subject_type": "human"},
            action_name="cancel_agent_session",
        )
        [event] = sink.events
        assert validate_event_schema(event, "2.0") == []
        validate_event_minimal(event)  # must not raise

    def test_override_without_action_name_still_works(self):
        logger, sink = make_logger()
        logger.audit_human_override(
            "agsess_1",
            actor={"subject_id": "clin_9", "subject_type": "human"},
        )
        [event] = sink.events
        # action.name may be absent or None
        assert event["action"].get("name") is None


class TestActingSubjectIdSeparation:
    """FIX B: acting_subject_id separates credential from instance."""

    def test_separated_ids_land_in_right_places(self):
        logger, sink = make_logger()
        logger.audit_agent_action(
            "READ",
            agent_subject_id="agent_cred_009",
            acting_subject_id="agent_inst_4471",
            agent=AGENT,
            authorizing_subject_id="clin_9",
            agent_session_id="agsess_1",
            delegation_type="supervised",
            resource={"type": "Patient", "id": "p1"},
        )
        [event] = sink.events
        assert event["actor"]["subject_id"] == "agent_cred_009"
        assert event["delegation"]["acting"]["subject_id"] == "agent_inst_4471"

    def test_separated_ids_schema_valid(self):
        pytest.importorskip("jsonschema")
        from bh_audit_logger._validation import validate_event_schema

        logger, sink = make_logger()
        logger.audit_agent_action(
            "READ",
            agent_subject_id="agent_cred_009",
            acting_subject_id="agent_inst_4471",
            agent=AGENT,
            authorizing_subject_id="clin_9",
            agent_session_id="agsess_1",
            delegation_type="supervised",
            resource={"type": "Patient", "id": "p1"},
        )
        assert validate_event_schema(sink.events[0], "2.0") == []

    def test_default_none_keeps_ids_identical(self):
        """Omitting acting_subject_id keeps current behavior (both IDs equal)."""
        logger, sink = make_logger()
        logger.audit_agent_action(
            "READ",
            agent_subject_id="agent_inst_1",
            agent=AGENT,
            authorizing_subject_id="clin_9",
            agent_session_id="agsess_1",
            delegation_type="supervised",
            resource={"type": "Patient", "id": "p1"},
        )
        [event] = sink.events
        assert event["actor"]["subject_id"] == "agent_inst_1"
        assert event["delegation"]["acting"]["subject_id"] == "agent_inst_1"


class TestV2SchemaConformance:
    def test_agent_event_passes_full_2_0_validation(self):
        pytest.importorskip("jsonschema")
        from bh_audit_logger._validation import validate_event_schema

        logger, sink = make_logger()
        logger.audit_agent_action(
            "READ",
            agent_subject_id="agent_inst_1",
            agent=AGENT,
            authorizing_subject_id="clin_9",
            agent_session_id="agsess_1",
            delegation_type="supervised",
            resource={"type": "Patient", "id": "p1"},
        )
        assert validate_event_schema(sink.events[0], "2.0") == []
