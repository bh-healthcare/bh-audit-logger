# Migrating from Schema 1.1 to 2.0

This guide covers what changed in bh-audit-schema v2.0 and how to update code that uses `bh-audit-logger`.

## Breaking changes in the schema

### New `actor.subject_type` value: `"agent"`

v2.0 introduces `"agent"` as a third value for `actor.subject_type` (alongside `"human"` and `"service"`).

For most consumers this is a **runtime-safe expansion** — existing events are unaffected. However, code that performs exhaustive matching on `subject_type` (e.g. `match`/`switch` statements or strict enum comparisons) must add an `"agent"` branch to avoid errors.

### New `action.type` value: `"OVERRIDE"`

v2.0 adds `"OVERRIDE"` to the `ActionType` enum for events where a human interrupts or cancels an agent session. Like `"agent"` above, this is runtime-safe but requires exhaustive-match updates.

### `delegation` block required when `actor.subject_type == "agent"`

If the actor is an agent, the event **must** include a `delegation` block (RFC 0001 §6, rule 1). An event with `subject_type: "agent"` and no `delegation` fails validation.

### `parent_agent_session_id` required when `chain_depth >= 2`

Chained delegation (sub-agents spawning further sub-agents) requires `parent_agent_session_id` whenever `chain_depth >= 2` (rule 2). Missing it also fails.

### `OVERRIDE` events: strict actor and resource requirements

An `OVERRIDE` action requires (rule 3):
- `actor.subject_type` must be `"human"` — agents cannot override themselves
- `resource.type` must be `"AgentSession"`
- `resource.id` must be present
- No `delegation` block is allowed on an OVERRIDE event

Violations raise regardless of `agent_event_downgrade_mode`.

## New `agent_event_downgrade_mode` config

v2.0 adds `agent_event_downgrade_mode` to `AuditLoggerConfig`:

```python
from bh_audit_logger import AuditLoggerConfig

config = AuditLoggerConfig(
    service_name="my-service",
    target_schema_version="1.1",            # or "1.0"
    agent_event_downgrade_mode="strip",     # "raise" (default) or "strip"
)
```

When targeting a v1.x schema version and an agent/delegation event arrives:

| `agent_event_downgrade_mode` | Behaviour |
|---|---|
| `"raise"` *(default)* | Raises `ValueError` — no silent data loss |
| `"strip"` | Collapses the event to the authorizing human actor; logs a `WARNING` |

**OVERRIDE events under a 1.x target always raise** regardless of this setting, because there is no safe 1.x representation for an OVERRIDE action.

## Valid and invalid event examples

### Valid: agent MCP read with delegation

```json
{
  "schema_version": "2.0",
  "actor": {
    "subject_id": "agent_cred_009",
    "subject_type": "agent",
    "org_id": "org_77"
  },
  "delegation": {
    "acting": {
      "subject_id": "agent_inst_4471",
      "subject_type": "agent",
      "agent": { "interface": "mcp", "vendor": "vendor_a", "model_family": "model_x" }
    },
    "authorizing": {
      "subject_id": "user_123",
      "subject_type": "human",
      "org_id": "org_77"
    },
    "delegation_type": "supervised",
    "agent_session_id": "agsess_01J9X0001",
    "chain_depth": 1
  },
  "action": { "type": "READ", "phi_touched": true, "data_classification": "PHI" },
  "resource": { "type": "Patient", "id": "pat_456" },
  "outcome": { "status": "SUCCESS" }
}
```

### Invalid: agent actor without delegation (rule 1 violation)

```json
{
  "schema_version": "2.0",
  "actor": {
    "subject_id": "agent_cred_009",
    "subject_type": "agent"
  },
  "action": { "type": "READ", "phi_touched": true, "data_classification": "PHI" },
  "resource": { "type": "Patient", "id": "pat_456" },
  "outcome": { "status": "SUCCESS" }
}
```

`actor.subject_type` is `"agent"` but no `delegation` block is present — this fails the RFC §6 rule 1 check.

### Invalid: chain_depth 2 without parent_agent_session_id (rule 2 violation)

```json
{
  "schema_version": "2.0",
  "actor": { "subject_id": "agent_cred_009", "subject_type": "agent" },
  "delegation": {
    "acting": {
      "subject_id": "agent_inst_4471",
      "subject_type": "agent",
      "agent": { "interface": "mcp" }
    },
    "authorizing": { "subject_id": "user_123", "subject_type": "human" },
    "delegation_type": "supervised",
    "agent_session_id": "agsess_X",
    "chain_depth": 2
  },
  "action": { "type": "READ" },
  "resource": { "type": "Patient", "id": "pat_456" },
  "outcome": { "status": "SUCCESS" }
}
```

`chain_depth` is `2` but `parent_agent_session_id` is absent — rule 2 violation.

### Invalid: OVERRIDE by an agent actor (rule 3 violation)

```json
{
  "schema_version": "2.0",
  "actor": { "subject_id": "agent_cred_009", "subject_type": "agent" },
  "delegation": {
    "acting": { "subject_id": "agent_inst_4471", "subject_type": "agent", "agent": { "interface": "api" } },
    "authorizing": { "subject_id": "user_123", "subject_type": "human" },
    "delegation_type": "autonomous",
    "agent_session_id": "agsess_X"
  },
  "action": { "type": "OVERRIDE", "name": "cancel" },
  "resource": { "type": "AgentSession", "id": "agsess_Y" },
  "outcome": { "status": "SUCCESS" }
}
```

The actor is an agent and a `delegation` block is present — OVERRIDE is reserved for human actors only.

## New helpers in bh-audit-logger v2.0.0

### `audit_agent_action()`

Emits a fully-structured agent event. Builds the `delegation` block for you:

```python
logger.audit_agent_action(
    "READ",
    agent_subject_id="agent_cred_009",
    agent={"interface": "mcp", "vendor": "vendor_a", "model_family": "model_x"},
    authorizing_subject_id="user_123",
    agent_session_id="agsess_01J9X0001",
    delegation_type="supervised",
    resource={"type": "Patient", "id": "pat_456", "patient_id": "pat_456"},
    phi_touched=True,
    data_classification="PHI",
    chain_depth=1,
)
```

If the authenticating credential differs from the acting agent instance (RFC 0001's three-role model — e.g. credential `agent_cred_009` running instance `agent_inst_4471`), pass `acting_subject_id="agent_inst_4471"`; it lands in `delegation.acting.subject_id` while `actor.subject_id` keeps the credential. Omitted, both carry `agent_subject_id`. The same parameter exists on the session-lifecycle helpers.

### `audit_human_override()`

Emits an OVERRIDE event for a human cancelling an agent session. Enforces `subject_type="human"` on the actor. Pass `action_name` to record the override category (RFC 0001 §7.3), and allowlist any metadata keys (`metadata_allowlist={"override_category"}`) or they are dropped:

```python
logger.audit_human_override(
    "agsess_01J9X0002",
    actor={"subject_id": "user_123", "subject_type": "human", "org_id": "org_77"},
    action_name="cancel_agent_session",
    metadata={"override_category": "user_cancelled"},
)
```

### `audit_agent_session_start()` / `audit_agent_session_end()`

Session lifecycle events. `_start` emits `CREATE / name="agent_session_start"` and `_end` emits `UPDATE / name="agent_session_end"` on the `AgentSession` resource:

```python
agent_desc = {"interface": "mcp", "vendor": "vendor_a", "model_family": "model_x",
              "model_version": "x-3.1", "harness": "mcp_gateway", "harness_version": "0.4.2"}

logger.audit_agent_session_start(
    agent_subject_id="agent_cred_009",
    agent=agent_desc,
    authorizing_subject_id="user_123",
    agent_session_id="agsess_01J9X0001",
    delegation_type="supervised",
    chain_depth=1,
)

# ... agent does work ...

logger.audit_agent_session_end(
    agent_subject_id="agent_cred_009",
    agent=agent_desc,
    authorizing_subject_id="user_123",
    agent_session_id="agsess_01J9X0001",
    delegation_type="supervised",
    chain_depth=1,
)
```

### `audit()` gains `delegation=` and `action_name=` kwargs

If you build the delegation block manually, pass it directly, and use `action_name=` to set a named action on any event:

```python
logger.audit(
    "READ",
    actor={"subject_id": "agent_cred_009", "subject_type": "agent"},
    delegation={
        "acting": {"subject_id": "agent_inst_4471", "subject_type": "agent",
                   "agent": {"interface": "api"}},
        "authorizing": {"subject_id": "user_123", "subject_type": "human"},
        "delegation_type": "supervised",
        "agent_session_id": "agsess_01J9X0001",
        "chain_depth": 1,
    },
    resource={"type": "ClinicalNote", "id": "note-999"},
    outcome={"status": "SUCCESS"},
)
```

## New exported types

v2.0 exports several new types from the top-level package:

```python
from bh_audit_logger import (
    DelegationBlock,
    AgentDescriptorBlock,
    ActingBlock,
    AuthorizingBlock,
    DelegationType,
    AgentInterface,
)
```

| Type | Description |
|---|---|
| `DelegationBlock` | The full `delegation` object in an audit event |
| `ActingBlock` | The `delegation.acting` sub-block describing the acting agent instance |
| `AuthorizingBlock` | The `delegation.authorizing` sub-block describing the authorizing human |
| `AgentDescriptorBlock` | The `acting.agent` descriptor (interface, vendor, model, harness) |
| `DelegationType` | `Literal["supervised", "autonomous", "scheduled"]` |
| `AgentInterface` | `Literal["ui_driving", "api", "mcp", "cli", "sdk"]` |

The `audit_agent_action()` helper rejects unknown descriptor keys and over-length values (max 128 chars per field); raw `audit()` callers should enable `validate_events=True` to catch descriptor violations at the schema level.

## Querying agent events in DynamoDB

### Which events did a human personally perform (not via an agent)?

`query_by_actor()` returns all events where `actor_subject_id` matches. For humans, this covers events they performed directly; agent-credential events carry the agent as `actor_subject_id`, not the delegating human, so those events do not appear here. To narrow to events the human personally authored (excluding any delegated-agent activity), filter client-side after the query:

```python
import json

events = sink.query_by_actor(subject_id="user_123")

# Events performed directly by the human (no delegation)
personal = [
    e for e in events
    if "delegation" not in json.loads(e["event_json"])
]
```

> **Why client-side?** The `delegation` field lives inside the `event_json` JSON blob and is not flattened to a top-level DynamoDB attribute or indexed in a GSI in this release. `FilterExpression` on nested JSON inside a String attribute is not supported by DynamoDB. Deep delegation queries (e.g. "all events authorised by user_123 across all agents") must parse `event_json` after the initial GSI query.

### Retrieving all events for an agent session

Agent session events carry `agent_session_id` inside the `delegation` block. In this release the recommended approach is to query by `actor_subject_id` (the credential/identity of the agent) and filter:

```python
events = sink.query_by_actor(subject_id="agent_cred_009")

session_events = [
    e for e in events
    if json.loads(e["event_json"]).get("delegation", {}).get("agent_session_id") == "agsess_01J9X0001"
]
```

## Compatibility with v1.x consumers

Services that still consume v1.1 events can continue targeting the old schema version. The logger will block agent/delegation data under a 1.x target unless you explicitly opt in to stripping:

```python
config = AuditLoggerConfig(
    service_name="my-service",
    target_schema_version="1.1",          # stay on 1.1 for now
    agent_event_downgrade_mode="strip",   # strip agent context rather than raise
)
```

When `"strip"` is active, agent-actor events are re-authored as the authorizing human with a `WARNING` log. No agent or delegation data appears in the emitted event.

To opt back in to v2.0 events for a service, set `target_schema_version="2.0"` (the new default).

## Emission tier (RFC §11)

This library provides **instrumented/cooperative-tier** emission (SDK instrumentation), as defined in RFC §11. Events are emitted explicitly by instrumented application code, not captured transparently at a network or OS layer.
