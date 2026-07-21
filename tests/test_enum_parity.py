"""Guard against drift between Python Literal types and vendored schema $defs."""

from typing import get_args

from bh_audit_logger._types import (
    ActionType,
    ActorType,
    AgentInterface,
    DataClassification,
    DelegationType,
    OutcomeStatus,
)
from bh_audit_logger.schema import load_schema


class TestEnumParity:
    def test_actor_type_matches_schema(self):
        schema = load_schema()
        assert set(get_args(ActorType)) == set(schema["$defs"]["SubjectType"]["enum"])

    def test_action_type_matches_schema(self):
        schema = load_schema()
        assert set(get_args(ActionType)) == set(schema["$defs"]["ActionType"]["enum"])

    def test_outcome_status_matches_schema(self):
        schema = load_schema()
        assert set(get_args(OutcomeStatus)) == set(schema["$defs"]["OutcomeStatus"]["enum"])

    def test_data_classification_matches_schema(self):
        schema = load_schema()
        assert set(get_args(DataClassification)) == set(
            schema["$defs"]["DataClassification"]["enum"]
        )

    def test_delegation_type_matches_schema(self):
        schema = load_schema()
        assert set(get_args(DelegationType)) == set(schema["$defs"]["DelegationType"]["enum"])

    def test_agent_interface_matches_schema(self):
        schema = load_schema()
        assert set(get_args(AgentInterface)) == set(schema["$defs"]["AgentInterface"]["enum"])
