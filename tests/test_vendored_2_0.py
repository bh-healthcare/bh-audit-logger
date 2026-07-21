"""Vendored v2.0 schema: presence, defaults, normative $defs, root-copy parity."""

import json
from pathlib import Path

from bh_audit_logger.schema import SCHEMA_VERSION, get_schema_path, load_schema


class TestVendored20:
    def test_load_schema_2_0(self):
        schema = load_schema("2.0")
        assert schema["properties"]["schema_version"]["const"] == "2.0"
        assert schema["$id"].endswith("/2.0/audit_event.schema.json")

    def test_module_defaults_are_2_0(self):
        assert SCHEMA_VERSION == "2.0"
        assert "2.0" in get_schema_path().parts
        assert load_schema() == load_schema("2.0")

    def test_v2_defs_match_rfc_normative_values(self):
        s = load_schema("2.0")
        assert set(s["$defs"]["SubjectType"]["enum"]) == {"human", "service", "agent"}
        assert set(s["$defs"]["DelegationType"]["enum"]) == {
            "supervised",
            "autonomous",
            "scheduled",
        }
        assert set(s["$defs"]["AgentInterface"]["enum"]) == {
            "ui_driving",
            "api",
            "mcp",
            "cli",
            "sdk",
        }
        assert "OVERRIDE" in s["$defs"]["ActionType"]["enum"]

    def test_root_vendored_copy_is_2_0(self):
        root = get_schema_path("2.0").parent.parent.parent / "audit_event.schema.json"
        assert json.loads(root.read_text()) == load_schema("2.0")

    def test_older_versions_still_load(self):
        assert load_schema("1.0")["properties"]["schema_version"]["const"] == "1.0"
        assert load_schema("1.1")["properties"]["schema_version"]["const"] == "1.1"

    def test_schema_version_is_2_0(self):
        """SCHEMA_VERSION constant must be 2.0."""
        assert SCHEMA_VERSION == "2.0"

    def test_get_schema_path_2_0(self):
        """get_schema_path("2.0") returns the correct path."""
        path = get_schema_path("2.0")
        assert path.exists()
        assert path.name == "audit_event.schema.json"
        assert "2.0" in str(path)

    def test_load_schema_2_0_explicit(self):
        """load_schema("2.0") returns a valid dict."""
        schema = load_schema("2.0")
        assert isinstance(schema, dict)
        assert "$schema" in schema
        assert "$defs" in schema

    def test_load_schema_default_is_2_0(self):
        """load_schema() without args defaults to 2.0."""
        schema = load_schema()
        assert isinstance(schema, dict)
        assert "$schema" in schema
        assert "$defs" in schema

    def test_schema_2_0_has_action_type_with_override(self):
        """v2.0 ActionType includes OVERRIDE."""
        schema = load_schema("2.0")
        action_types = schema["$defs"]["ActionType"]["enum"]
        assert "OVERRIDE" in action_types
        # v2.0 has these
        expected = {
            "READ",
            "CREATE",
            "UPDATE",
            "DELETE",
            "EXPORT",
            "LOGIN",
            "LOGOUT",
            "PRINT",
            "OVERRIDE",
            "OTHER",
        }
        assert set(action_types) == expected

    def test_schema_2_0_outcome_status(self):
        """v2.0 OutcomeStatus enum."""
        schema = load_schema("2.0")
        outcomes = schema["$defs"]["OutcomeStatus"]["enum"]
        expected = {"SUCCESS", "FAILURE", "DENIED"}
        assert set(outcomes) == expected

    def test_schema_2_0_data_classification(self):
        """v2.0 DataClassification enum."""
        schema = load_schema("2.0")
        classifications = schema["$defs"]["DataClassification"]["enum"]
        expected = {"PHI", "PII", "NONE", "UNKNOWN"}
        assert set(classifications) == expected

    def test_vendored_md_exists_2_0(self):
        """VENDORED.md must exist for v2.0 with proper metadata."""
        vendored_path = (
            Path(__file__).parent.parent
            / "src"
            / "bh_audit_logger"
            / "schema"
            / "versions"
            / "2.0"
            / "VENDORED.md"
        )
        assert vendored_path.exists(), f"VENDORED.md not found at {vendored_path}"
        content = vendored_path.read_text()
        assert "v2.0.0" in content
        assert "4b505efcd93e1d5f5001b606f7c4dd3252de7ad2" in content
        assert "byte-for-byte copy" in content
