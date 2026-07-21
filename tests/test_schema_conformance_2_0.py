"""Validate the upstream v2.0 example corpus against the vendored schema.

Positives must pass full validation AND the minimal validator; negatives
must fail full validation (and the three §6-rule negatives must also fail
the minimal validator).
"""

import json
from pathlib import Path

import pytest

pytest.importorskip("jsonschema")

from bh_audit_logger._validation import validate_event_schema
from bh_audit_logger.validation import ValidationError, validate_event_minimal

FIXTURES = Path(__file__).parent / "fixtures" / "2.0"
POSITIVE = sorted((FIXTURES / "positive").glob("*.json"))
NEGATIVE = sorted((FIXTURES / "negative").glob("*.json"))

# Negatives that violate the three RFC §6 rules the minimal validator enforces.
MINIMAL_CATCHABLE = {
    "01_agent_actor_without_delegation.json",
    "02_chain_depth_2_without_parent.json",
    "03_parent_without_depth_2.json",
    "04_override_by_agent.json",
    "05_override_with_delegation.json",
    "06_override_wrong_resource_type.json",
    "07_override_missing_resource_id.json",
}


@pytest.mark.parametrize("path", POSITIVE, ids=lambda p: p.name)
def test_positive_examples_validate(path):
    event = json.loads(path.read_text())
    assert validate_event_schema(event, "2.0") == []
    validate_event_minimal(event)  # no raise


# Per-fixture expected-error substrings (derived from actual schema error messages).
# Each entry maps the fixture filename to a substring that must appear in at least
# one of the errors returned by validate_event_schema().
_EXPECTED_ERROR_SUBSTRINGS: dict[str, str] = {
    # 01: agent actor has no delegation block
    "01_agent_actor_without_delegation.json": "'delegation' is a required property",
    # 02: chain_depth 2 without parent_agent_session_id
    "02_chain_depth_2_without_parent.json": "'parent_agent_session_id' is a required property",
    # 03: parent_agent_session_id present but chain_depth is only 1
    "03_parent_without_depth_2.json": "is less than the minimum of 2",
    # 04: OVERRIDE action requires human actor (const "human")
    "04_override_by_agent.json": "'human' was expected",
    # 05: OVERRIDE with delegation present — schema rejects via if/then/else
    "05_override_with_delegation.json": "",  # complex allOf/if-then; just assert non-empty
    # 06: OVERRIDE with wrong resource.type (must be AgentSession)
    "06_override_wrong_resource_type.json": "'AgentSession' was expected",
    # 07: OVERRIDE missing resource.id (required)
    "07_override_missing_resource_id.json": "'id' is a required property",
    # 08: delegation.acting.subject_type must be "agent" (const)
    "08_acting_subject_type_human.json": "'agent' was expected",
    # 09: delegation.authorizing.subject_type must be "human" (const)
    "09_authorizing_subject_type_agent.json": "'human' was expected",
    # 10: agent descriptor missing required "interface" key
    "10_agent_descriptor_missing_interface.json": "'interface' is a required property",
    # 11: interface value outside allowed enum
    "11_agent_interface_outside_enum.json": "is not one of",
    # 12: delegation has additional property (additionalProperties: false)
    "12_delegation_extra_property.json": "Additional properties are not allowed",
    # 13: metadata value is a nested object (must be scalar)
    "13_metadata_nested_object.json": "is not of type",
}


@pytest.mark.parametrize("path", NEGATIVE, ids=lambda p: p.name)
def test_negative_examples_rejected(path):
    event = json.loads(path.read_text())
    errors = validate_event_schema(event, "2.0")
    assert errors != [], f"Expected validation errors for {path.name} but got none"

    expected_substr = _EXPECTED_ERROR_SUBSTRINGS.get(path.name, "")
    if expected_substr:
        assert any(expected_substr in err for err in errors), (
            f"For {path.name}: expected substring {expected_substr!r} in errors,\ngot: {errors}"
        )


@pytest.mark.parametrize(
    "path",
    [p for p in NEGATIVE if p.name in MINIMAL_CATCHABLE],
    ids=lambda p: p.name,
)
def test_minimal_validator_catches_rfc6_negatives(path):
    event = json.loads(path.read_text())
    with pytest.raises(ValidationError):
        validate_event_minimal(event)
