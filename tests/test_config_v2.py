"""v2.0 config surface: defaults and new knobs."""

from bh_audit_logger import AuditLoggerConfig


class TestConfigV2:
    def test_default_target_is_2_0(self):
        cfg = AuditLoggerConfig(service_name="svc")
        assert cfg.target_schema_version == "2.0"

    def test_downgrade_mode_default_is_raise(self):
        cfg = AuditLoggerConfig(service_name="svc")
        assert cfg.agent_event_downgrade_mode == "raise"

    def test_v1_targets_still_accepted(self):
        cfg_1_0 = AuditLoggerConfig(service_name="svc", target_schema_version="1.0")
        assert cfg_1_0.target_schema_version == "1.0"
        cfg_1_1 = AuditLoggerConfig(service_name="svc", target_schema_version="1.1")
        assert cfg_1_1.target_schema_version == "1.1"

    def test_agent_default_actor_type_accepted(self):
        cfg = AuditLoggerConfig(service_name="svc", default_actor_type="agent")
        assert cfg.default_actor_type == "agent"
