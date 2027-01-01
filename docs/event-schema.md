# CyberSentinel — Event Schema and Data Model

**Status:** Documentation for the existing contracts
**Contract version:** 1.0
**Authority:** JSON Schema files in `schemas/`

## 1. Purpose and authority

This document explains the shared data exchanged by Red, Blue, and Purple Teams.

The following files are the authoritative version 1.0 contracts:

- `schemas/simulation.schema.json`
- `schemas/network_event.schema.json`
- `schemas/alert.schema.json`
- `schemas/evaluation.schema.json`

**The JSON Schema files take precedence over this prose.** This document must be corrected when it disagrees with a schema. Do not independently change shared schemas. A structural change must be discussed and agreed upon by affected contributors before the schema, implementation, documentation, and tests are changed together.

## 2. Data entities and ownership

| Entity | Meaning | Producer |
|---|---|---|
| Simulation | What a Red Team scenario attempted and the local execution result | Red Team |
| Network event | A normalized observation derived from captured traffic | Blue Team |
| Alert | A detection decision supported by observed network events | Blue Team |
| Evaluation | Purple Team's assessment of one simulation against observations and alerts | Purple Team |

The entities describe different perspectives and must not be treated as interchangeable.

**Detection boundary:** Blue Team uses observed traffic only. Red Team simulation records are reserved for Purple Team correlation and evaluation.

## 3. Common conventions

### Schema version

The shared records use:

```json
"schema_version": "1.0"
```

This is the exchange-contract version, not the application release number.

### Identifiers

Runtime record identifiers use UUIDs where required by the schemas. Scenario identifiers use the project convention, for example `TS-01`.

### Timestamps

Shared timestamps use UTC ISO 8601 date-time values ending in `Z`.

The schema-defined timestamps are:
- Simulation: `started_at`, `ended_at`
- Network event: `observed_at`, and optional `processed_at`
- Alert: `detected_at`
- Evaluation: `evaluated_at`

Do not add `captured_at` or `imported_at` to a shared record unless a future agreed schema revision introduces them. Internal application timestamps are not automatically shared contract fields.

### Network endpoints

Network-event `source` and `destination`, and the simulation `target`, use the property `ip`, not `ip_address`. Endpoint port is optional where the schema allows it.

### Missing values

Required fields must be present. Optional fields may be omitted. Use `null` only where the schema explicitly permits it. Do not invent placeholder values for unknown observations.

## 4. Simulation record

A simulation record describes one execution of a predefined Red Team scenario.

Required top-level fields:
- `schema_version`
- `simulation_id`
- `scenario_id`
- `scenario_name`
- `protocol`
- `target`
- `started_at`
- `ended_at`
- `status`
- `statistics`

The target contains `ip` and `port`. The protocol is one of `TCP`, `DNS`, or `HTTP`. The status is one of `completed`, `failed`, `cancelled`, or `partial`.

The statistics object requires:
- `attempted_count`
- `successful_send_count`
- `failed_send_count`

The optional `description` may provide additional context.

A successful local send does not prove that a destination received or processed a packet.

Illustrative structure (values must be replaced with actual generated values):

```json
{
  "schema_version": "1.0",
  "simulation_id": "550e8400-e29b-41d4-a716-446655440000",
  "scenario_id": "TS-01",
  "scenario_name": "TCP Connection Attempts",
  "protocol": "TCP",
  "target": {
    "ip": "127.0.0.1",
    "port": 8080
  },
  "started_at": "2026-12-18T10:30:00.000Z",
  "ended_at": "2026-12-18T10:30:05.000Z",
  "status": "completed",
  "statistics": {
    "attempted_count": 5,
    "successful_send_count": 5,
    "failed_send_count": 0
  }
}
```

## 5. Network event

A network event describes one normalized observation derived from captured network traffic. It is not automatically a complete connection, session, or scenario.

Required fields:
- `schema_version`
- `event_id`
- `capture_session_id`
- `observed_at`
- `source`
- `destination`
- `transport_protocol`
- `event_type`

`source` and `destination` contain `ip` and may contain `port`.

Allowed transport protocols:
- `TCP`
- `UDP`
- `ICMP`
- `OTHER`

Optional fields include:
- `application_protocol`
- `protocol_metadata`
- `packet_length`
- `processing_status`
- `processed_at`

The application protocol, when present, is constrained by the schema (including `DNS`, `HTTP`, `HTTPS`, `SSH`, and `OTHER`, with null permitted where specified).

Allowed event types:
- `tcp_packet`
- `udp_packet`
- `dns_query`
- `http_request`
- `other`

### Protocol metadata

`protocol_metadata` is a restricted object. Its supported properties include:
- `tcp_flags`
- `dns_query_name`
- `dns_query_type`
- `dns_response_code`
- `http_method`
- `http_path`
- `http_status_code`

Use the exact schema property names. For DNS, the names are `dns_query_name`, `dns_query_type`, and `dns_response_code`; do not use shortened alternatives such as `query_name` or `query_type`.

Illustrative TCP event:

```json
{
  "schema_version": "1.0",
  "event_id": "650e8400-e29b-41d4-a716-446655440001",
  "capture_session_id": "750e8400-e29b-41d4-a716-446655440002",
  "observed_at": "2026-12-18T10:30:01.000Z",
  "source": {
    "ip": "127.0.0.1",
    "port": 49152
  },
  "destination": {
    "ip": "127.0.0.1",
    "port": 8080
  },
  "transport_protocol": "TCP",
  "event_type": "tcp_packet",
  "protocol_metadata": {
    "tcp_flags": ["SYN"]
  }
}
```

Illustrative DNS metadata:

```json
{
  "dns_query_name": "test.example",
  "dns_query_type": "A",
  "dns_response_code": 0
}
```

Only include response-code information when it is actually available and valid for the schema.

## 6. Alert

An alert represents suspicious behavior identified by Blue Team detection logic. It is not simply a packet record.

Required fields:
- `schema_version`
- `alert_id`
- `rule_id`
- `rule_version`
- `severity`
- `title`
- `description`
- `detected_at`
- `event_ids`
- `evidence`

Severity is constrained by the schema. The `event_ids` array is nonempty and contains unique UUID references.

**Important:** `evidence` is a nonempty array of objects, not one object. Every evidence item requires:
- `description`
- `event_ids`

Each evidence item's `event_ids` identifies the observations supporting that evidence. Optional properties may include `observed_value` and `expected_value`, as defined by the schema.

Illustrative alert structure:

```json
{
  "schema_version": "1.0",
  "alert_id": "950e8400-e29b-41d4-a716-446655440004",
  "rule_id": "TCP-REPEATED-CONNECTIONS",
  "rule_version": "1.0.0",
  "severity": "medium",
  "title": "Repeated TCP Connection Attempts",
  "description": "Repeated connection behavior was observed within the configured detection window.",
  "detected_at": "2026-12-18T10:30:04.000Z",
  "event_ids": [
    "650e8400-e29b-41d4-a716-446655440001"
  ],
  "evidence": [
    {
      "description": "Observed TCP events exceeded the configured threshold.",
      "event_ids": [
        "650e8400-e29b-41d4-a716-446655440001"
      ],
      "observed_value": 12,
      "expected_value": 10
    }
  ]
}
```

The example is illustrative. All referenced IDs must correspond to real records in the relevant dataset.

## 7. Evaluation

An evaluation record describes Purple Team's assessment of **one simulation**.

Required top-level fields:
- `schema_version`
- `evaluation_id`
- `simulation_id`
- `evaluated_at`
- `correlation_status`
- `attempted_activity`
- `observed_activity`
- `detection_result`
- `limitations`

`correlation_status` is one of:
- `matched`
- `partial`
- `unmatched`
- `inconclusive`

`attempted_activity` requires `attempted_count` and may include `protocol`.

`observed_activity` requires:
- `observed_count`
- `event_ids`

`detection_result` requires:
- `outcome`
- `detected_count`
- `alert_ids`

The outcome is one of:
- `detected`
- `observed_not_detected`
- `not_observed`
- `inconclusive`

An optional `metrics` object may contain:
- `observation_rate`
- `detection_rate`

Each metric is a number between 0 and 1, or `null` where permitted. These values are rates, not percentages from 0 to 100.

The evaluation schema does not define a top-level `outcome`, a `detected` boolean, or `related_alert_ids`. Use the nested fields above.

Illustrative evaluation structure:

```json
{
  "schema_version": "1.0",
  "evaluation_id": "a50e8400-e29b-41d4-a716-446655440005",
  "simulation_id": "550e8400-e29b-41d4-a716-446655440000",
  "evaluated_at": "2026-12-18T10:31:00.000Z",
  "correlation_status": "matched",
  "attempted_activity": {
    "attempted_count": 5,
    "protocol": "TCP"
  },
  "observed_activity": {
    "observed_count": 5,
    "event_ids": [
      "650e8400-e29b-41d4-a716-446655440001"
    ]
  },
  "detection_result": {
    "outcome": "detected",
    "detected_count": 5,
    "alert_ids": [
      "950e8400-e29b-41d4-a716-446655440004"
    ]
  },
  "metrics": {
    "observation_rate": 1.0,
    "detection_rate": 1.0
  },
  "limitations": []
}
```

The example is structural and illustrative. Real metrics must follow the implementation's documented evaluation unit. Do not infer a perfect detection rate merely because one alert references several packets.

## 8. Relationships and correlation

- One simulation may correspond to many network events.
- One alert may reference many network events.
- An event may support more than one alert if separate rules identify different behavior.
- One evaluation record references exactly one simulation.
- Correlation should consider time, addresses, ports, protocol, event patterns, and other available evidence.
- Timestamp proximity alone does not prove that records describe the same activity.
- Missing observations may reflect traffic loss, capture visibility, filtering, parsing, or actual non-delivery. Preserve that uncertainty.

## 9. Validation

Structural validation is performed against the JSON Schema contracts. Application-level validation is also needed for relationships that a single JSON Schema cannot establish, such as:
- whether referenced event IDs exist;
- whether referenced alert IDs exist;
- whether the evaluation's simulation ID exists;
- whether timestamps and counts are logically consistent;
- whether duplicate identifiers occur across an exchange.

A structurally valid record is not automatically semantically correct.

## 10. Versioning and change control

The current shared exchange version is `1.0`.

No contributor should independently change a shared schema. A proposed structural change must:
1. identify the limitation in the current contract;
2. explain affected producers and consumers;
3. be discussed and agreed upon by affected contributors;
4. update the schema and version appropriately;
5. update documentation, models, validators, fixtures, and tests together.

## 11. Privacy

Exchange only metadata needed for detection and evaluation. Do not store full payloads by default. Protect PCAPs and runtime databases, avoid credentials and secrets, and keep sensitive local artifacts out of source control.
