# CyberSentinel — Event Schema and Data Model

**Document:** Event Schema and Data Model
**Project:** CyberSentinel — Purple Team Security Lab
**Status:** Draft for review
**Version:** 0.1
**Related documents:**
- `docs/architecture.md`
- `docs/threat-model.md`
- `docs/development-contract.md`
- `docs/communication-protocol.md`

---

## 1. Introduction

### 1.1 Purpose

This document defines the shared data model used by CyberSentinel.

The Red, Blue, and Purple Teams are developed independently, but they must exchange information in a consistent format.

This document establishes:

1. The structure of simulation records.
2. The structure of normalized network events.
3. The structure of security alerts.
4. The structure of evaluation results.
5. Shared identifiers and field conventions.
6. Relationships between records.
7. Validation and versioning requirements.
8. Examples of valid data.

The corresponding JSON Schema files in the `schemas/` directory will enforce these definitions.

### 1.2 Why a Shared Data Model Is Necessary

Consider a simulation where Red Team generates repeated TCP connection attempts.

Three different things happen:

1. Red Team records what it attempted.
2. Blue Team records what it actually observed.
3. Purple Team determines whether the observed behavior was detected.

These records describe related activity, but they represent different perspectives.

If the teams use inconsistent field names, identifiers, or definitions, Purple Team cannot reliably correlate their outputs.

The shared data model prevents this problem.

### 1.3 Core Data Principle

CyberSentinel distinguishes between four primary data entities:

| Entity | Represents | Produced by |
|---|---|---|
| Simulation | Activity attempted and execution results. | Red Team |
| Network Event | Network activity actually observed and normalized. | Blue Team |
| Alert | Suspicious behavior identified by detection logic. | Blue Team |
| Evaluation | Analysis of simulation, observation, and detection results. | Purple Team |

These entities must remain logically separate.

---

## 2. Data Model Overview

### 2.1 High-Level Relationships

```mermaid
flowchart TD
    S["Simulation Record"]
    N["Normalized Network Events"]
    A["Security Alerts"]
    E["Evaluation Record"]

    S -->|"Correlation by Purple"| E
    N -->|"Correlation by Purple"| E
    A -->|"Correlation by Purple"| E

    N -->|"Evidence references"| A
```

### 2.2 Entity Responsibilities

**Simulation Record**

Describes what Red Team intended to execute and what its execution process reported.

**Network Event**

Describes network activity observed by Blue Team.

**Security Alert**

Describes suspicious behavior identified by a Blue Team detection rule, supported by observed evidence.

**Evaluation Record**

Describes how Purple Team compared the simulation, observed activity, and detection results.

### 2.3 Important Separation

The Blue Team must not consume Red Team simulation manifests as detection input.

For example:

- Red Team reports 20 attempted TCP connection requests.
- Blue Team observes 18 corresponding connection attempts.
- Blue Team generates an alert based on the observed behavior.
- Purple Team compares the three results.

Blue Team must not generate an alert merely because the Red Team manifest says that 20 attempts occurred.

This separation is essential for evaluating detection independently.

---

## 3. Common Data Conventions

All four entities follow common conventions.

### 3.1 Schema Version

Every exported record must identify the schema version it follows.

Field:

```json
"schema_version": "1.0"
```

The schema version identifies the structure of the record, not the software release version.

### 3.2 Identifier Format

Runtime-generated identifiers should use UUIDs.

Example:

```text
550e8400-e29b-41d4-a716-446655440000
```

Scenario identifiers use stable project-defined values.

Examples:

```text
TS-01
TS-02
TS-03
```

### 3.3 Timestamp Format

All shared timestamps must use ISO 8601 in UTC.

Example:

```text
2026-12-18T10:30:00.000Z
```

The system must distinguish between:

- When activity occurred.
- When traffic was captured.
- When data was processed.
- When a detection was generated.
- When data was imported.

A processing timestamp must never be substituted for an unavailable capture timestamp.

### 3.4 Null and Missing Values

The following rules apply:

- Required fields must always be present.
- Optional fields may be omitted when unavailable.
- `null` should only be used when explicitly permitted by the schema.
- Unknown values must not be replaced with invented values.
- An unavailable field must not be represented as a misleading default.

For example, an unknown application protocol must not automatically be labeled HTTP.

### 3.5 Network Address Representation

IP addresses must use standard textual notation.

Examples:

```text
192.168.1.20
2001:db8::1
```

Ports must be integers within the valid port range.

The source and destination addresses describe observed packet fields. They do not independently prove the identity of the communicating devices.

### 3.6 Protocol Naming

Use consistent uppercase protocol names.

Examples:

```text
TCP
UDP
ICMP
DNS
HTTP
HTTPS
```

Transport protocol and application protocol must be represented separately.

For example:

```json
{
  "transport_protocol": "UDP",
  "application_protocol": "DNS"
}
```

---

## 4. Simulation Record

### 4.1 Definition

A Simulation Record describes one execution of a predefined Red Team scenario.

It records:

- What scenario was selected.
- Which authorized target was selected.
- What activity the simulator attempted.
- When execution started and ended.
- Whether execution completed or failed.
- What execution statistics were reported.

It does not prove that the target received the traffic.

### 4.2 Required Fields

| Field | Type | Description |
|---|---|---|
| `schema_version` | String | Schema version. |
| `simulation_id` | UUID string | Unique simulation execution identifier. |
| `scenario_id` | String | Predefined scenario identifier. |
| `scenario_name` | String | Human-readable scenario name. |
| `protocol` | String | Main protocol involved. |
| `target` | Object | Authorized test target information. |
| `started_at` | Timestamp | Execution start time. |
| `ended_at` | Timestamp | Execution end time. |
| `status` | String | Execution outcome. |
| `statistics` | Object | Attempted activity statistics. |

### 4.3 Simulation Status

Allowed status values:

| Status | Meaning |
|---|---|
| `completed` | Simulation completed its configured execution. |
| `failed` | Simulation failed before completing. |
| `cancelled` | Simulation was intentionally stopped. |
| `partial` | Some configured activity executed, but execution was incomplete. |

A completed simulation does not imply that all packets reached their destination.

### 4.4 Statistics

The statistics object should distinguish between attempted activity and locally reported execution outcomes.

Suggested fields:

| Field | Type | Meaning |
|---|---|---|
| `attempted_count` | Integer | Number of activity attempts. |
| `successful_send_count` | Integer | Number of sends reported successful by the local sending mechanism. |
| `failed_send_count` | Integer | Number of sends reported unsuccessful. |

These fields must not be interpreted as confirmed network delivery.

### 4.5 Example Simulation Record

```json
{
  "schema_version": "1.0",
  "simulation_id": "550e8400-e29b-41d4-a716-446655440000",
  "scenario_id": "TS-01",
  "scenario_name": "Repeated TCP Connection Attempts",
  "protocol": "TCP",
  "target": {
    "ip_address": "192.168.1.100",
    "port": 8080
  },
  "started_at": "2026-12-18T10:30:00.000Z",
  "ended_at": "2026-12-18T10:30:05.000Z",
  "status": "completed",
  "statistics": {
    "attempted_count": 20,
    "successful_send_count": 20,
    "failed_send_count": 0
  }
}
```

This is illustrative test data. The example does not authorize sending traffic to that address.

### 4.6 Ownership

The Red Team is responsible for:

- Creating simulation records.
- Generating unique simulation identifiers.
- Recording execution results.
- Validating records before export.
- Preserving the distinction between attempted activity and confirmed observation.

---

## 5. Normalized Network Event

### 5.1 Definition

A Network Event represents network activity observed by the Blue Team and converted into a structured record.

The event originates from:

- Live packet capture.
- Offline PCAP processing.

The event must describe what the Blue Team actually observed, not what another subsystem claims happened.

### 5.2 Event Granularity

For version 1.0, a normalized network event represents **one protocol observation** derived from captured network traffic.

Examples:

- An observed TCP packet.
- An observed DNS query.
- An observed HTTP request.

An event is not automatically equivalent to a complete connection or application session.

Connection tracking and behavioral analysis may aggregate multiple events to identify patterns.

This distinction prevents confusion between individual packet observations and higher-level behavior.

### 5.3 Required Fields

| Field | Type | Description |
|---|---|---|
| `schema_version` | String | Schema version. |
| `event_id` | UUID string | Unique event identifier. |
| `capture_session_id` | UUID string | Capture or PCAP-processing session identifier. |
| `observed_at` | Timestamp | Packet observation timestamp. |
| `source` | Object | Observed source information. |
| `destination` | Object | Observed destination information. |
| `transport_protocol` | String | Transport-layer protocol. |
| `event_type` | String | Type of network observation. |

### 5.4 Optional Fields

| Field | Type | Description |
|---|---|---|
| `application_protocol` | String | Identified application protocol. |
| `protocol_metadata` | Object | Protocol-specific metadata. |
| `packet_length` | Integer | Observed packet length in bytes. |
| `processing_status` | String | Result of event processing. |
| `processed_at` | Timestamp | Application processing time. |

Optional fields should only be populated when the relevant information is available.

### 5.5 Source and Destination Objects

Both objects use a consistent structure.

| Field | Type | Description |
|---|---|---|
| `ip_address` | String | Observed IP address. |
| `port` | Integer | Observed transport port, when applicable. |

For protocols without transport ports, the `port` field may be omitted.

### 5.6 Event Types

Initial supported event types:

| Event type | Meaning |
|---|---|
| `tcp_packet` | An observed TCP packet. |
| `udp_packet` | An observed UDP packet. |
| `dns_query` | An identified DNS query. |
| `http_request` | An identified HTTP request. |
| `other` | A supported observation that does not match the specific event types above. |

An event type describes the normalized observation, not a security classification.

### 5.7 Protocol Metadata

Protocol-specific information belongs inside `protocol_metadata`.

Examples:

**TCP metadata**

- TCP flags.
- Sequence number, when needed.
- Acknowledgment information, when needed.

**DNS metadata**

- Queried domain.
- Query type.
- Response code, when available.

**HTTP metadata**

- HTTP method.
- Request path, subject to data minimization.
- HTTP status code, when available.

Only fields needed for detection and evaluation should be retained.

Full packet payloads must not be stored by default.

### 5.8 Example TCP Network Event

```json
{
  "schema_version": "1.0",
  "event_id": "650e8400-e29b-41d4-a716-446655440001",
  "capture_session_id": "750e8400-e29b-41d4-a716-446655440002",
  "observed_at": "2026-12-18T10:30:01.000Z",
  "source": {
    "ip_address": "192.168.1.20",
    "port": 49152
  },
  "destination": {
    "ip_address": "192.168.1.100",
    "port": 8080
  },
  "transport_protocol": "TCP",
  "application_protocol": null,
  "event_type": "tcp_packet",
  "packet_length": 60,
  "protocol_metadata": {
    "tcp_flags": ["SYN"]
  }
}
```

### 5.9 Example DNS Network Event

```json
{
  "schema_version": "1.0",
  "event_id": "850e8400-e29b-41d4-a716-446655440003",
  "capture_session_id": "750e8400-e29b-41d4-a716-446655440002",
  "observed_at": "2026-12-18T10:30:02.000Z",
  "source": {
    "ip_address": "192.168.1.20",
    "port": 53000
  },
  "destination": {
    "ip_address": "192.168.1.1",
    "port": 53
  },
  "transport_protocol": "UDP",
  "application_protocol": "DNS",
  "event_type": "dns_query",
  "protocol_metadata": {
    "query_name": "example.com",
    "query_type": "A"
  }
}
```

### 5.10 Ownership

The Blue Team is responsible for:

- Assigning event identifiers.
- Recording the capture session.
- Normalizing observed traffic.
- Preserving observation timestamps.
- Handling incomplete or malformed packets.
- Validating event records before export.

---

## 6. Security Alert

### 6.1 Definition

A Security Alert represents a suspicious behavior identified by the Blue Team Detection Engine.

An alert must be supported by observed evidence.

An alert is not simply a copy of a network event. It is the result of applying detection logic to one or more observations.

### 6.2 Required Fields

| Field | Type | Description |
|---|---|---|
| `schema_version` | String | Schema version. |
| `alert_id` | UUID string | Unique alert identifier. |
| `rule_id` | String | Detection rule identifier. |
| `rule_version` | String | Version of the rule used. |
| `severity` | String | Alert severity. |
| `title` | String | Short alert title. |
| `description` | String | Explanation of the suspicious behavior. |
| `detected_at` | Timestamp | Detection timestamp. |
| `event_ids` | Array of UUID strings | Supporting network event identifiers. |
| `evidence` | Object | Evidence supporting the detection. |

### 6.3 Alert Severity

Allowed severity levels:

| Severity | Meaning |
|---|---|
| `low` | Suspicious behavior with limited apparent significance. |
| `medium` | Behavior that deserves investigation. |
| `high` | Strong indication of potentially harmful activity. |
| `critical` | Behavior requiring immediate attention within the lab context. |

Severity describes the detection rule's assessment, not a confirmed compromise.

### 6.4 Detection Rule Version

Each alert must identify the rule version that generated it.

This allows the project to reproduce and compare detection behavior when rules change.

### 6.5 Evidence

Evidence should contain measurable facts that support the alert.

Possible examples:

- Number of observed events.
- Number of distinct destination ports.
- DNS query frequency.
- HTTP request frequency.
- Relevant event identifiers.
- Detection threshold.

Evidence must be derived from Blue Team observations.

### 6.6 Example Security Alert

```json
{
  "schema_version": "1.0",
  "alert_id": "950e8400-e29b-41d4-a716-446655440004",
  "rule_id": "TCP-REPEATED-CONNECTIONS",
  "rule_version": "1.0.0",
  "severity": "medium",
  "title": "Repeated TCP Connection Attempts",
  "description": "Multiple TCP connection attempts were observed from one source within the configured detection window.",
  "detected_at": "2026-12-18T10:30:04.000Z",
  "event_ids": [
    "650e8400-e29b-41d4-a716-446655440001"
  ],
  "evidence": {
    "observed_attempt_count": 20,
    "detection_window_seconds": 5,
    "threshold": 10
  }
}
```

The example demonstrates the data structure. In an actual alert, `event_ids` must reference the real supporting observations.

### 6.7 Ownership

The Blue Team is responsible for:

- Generating alerts.
- Assigning alert identifiers.
- Recording rule identifiers and versions.
- Referencing supporting event identifiers.
- Recording detection evidence.
- Validating alerts before export.

---

## 7. Evaluation Record

### 7.1 Definition

An Evaluation Record describes Purple Team's analysis of a simulation and its corresponding observations and detections.

It compares:

1. What Red Team attempted.
2. What Blue Team observed.
3. What Blue Team detected.

It must also document uncertainty and incomplete evidence.

### 7.2 Required Fields

| Field | Type | Description |
|---|---|---|
| `schema_version` | String | Schema version. |
| `evaluation_id` | UUID string | Unique evaluation identifier. |
| `simulation_id` | UUID string | Simulation being evaluated. |
| `evaluated_at` | Timestamp | Evaluation timestamp. |
| `correlation_status` | String | Result of the correlation process. |
| `attempted_activity` | Object | Simulation activity summary. |
| `observed_activity` | Object | Observed event summary. |
| `detection_result` | Object | Detection summary. |
| `limitations` | Array of strings | Known evaluation limitations. |

### 7.3 Correlation Status

Allowed values:

| Status | Meaning |
|---|---|
| `matched` | Sufficient evidence connects the records. |
| `partial` | Some evidence matches, but the relationship is incomplete. |
| `unmatched` | No sufficiently supported relationship was found. |
| `inconclusive` | Available information is insufficient to determine the relationship. |

An unmatched record does not automatically mean the detection system failed.

### 7.4 Evaluation Outcome

The evaluation should distinguish these outcomes:

| Outcome | Meaning |
|---|---|
| `detected` | Relevant activity was observed and a related alert was identified. |
| `observed_not_detected` | Relevant activity was observed, but no related alert was identified. |
| `not_observed` | The attempted activity was not found in the available observations. |
| `inconclusive` | Evidence is insufficient for a reliable conclusion. |

These outcomes are not interchangeable.

For example, `not_observed` does not prove that the simulator failed. The traffic may have been dropped, missed by capture, or excluded from the available PCAP.

### 7.5 Evaluation Metrics

The initial evaluation should calculate metrics only when their required evidence is available.

Possible metrics:

**Observation rate**

\[
\text{Observation Rate} =
\frac{\text{Observed Activity}}{\text{Attempted Activity}}
\times 100
\]

**Detection rate**

\[
\text{Detection Rate} =
\frac{\text{Detected Observed Activity}}{\text{Observed Activity}}
\times 100
\]

These are simplified project metrics. Their definitions and counting units must be consistent across experiments.

For example, if the evaluation uses individual packets, both numerator and denominator must use packet counts. If it uses grouped activity units, both must use those same units.

When the denominator is zero, the metric must be reported as unavailable rather than calculated.

### 7.6 Example Evaluation Record

```json
{
  "schema_version": "1.0",
  "evaluation_id": "a50e8400-e29b-41d4-a716-446655440005",
  "simulation_id": "550e8400-e29b-41d4-a716-446655440000",
  "evaluated_at": "2026-12-18T10:31:00.000Z",
  "correlation_status": "matched",
  "outcome": "detected",
  "attempted_activity": {
    "attempted_count": 20
  },
  "observed_activity": {
    "observed_count": 18
  },
  "detection_result": {
    "related_alert_ids": [
      "950e8400-e29b-41d4-a716-446655440004"
    ],
    "detected": true
  },
  "metrics": {
    "observation_rate": 90.0,
    "detection_rate": 100.0
  },
  "limitations": [
    "Two attempted activities were not found in the available capture."
  ]
}
```

The percentages are illustrative. Actual metrics must be calculated from validated records using documented counting rules.

### 7.7 Ownership

The Purple Team is responsible for:

- Importing and validating records.
- Correlating related activity.
- Calculating evaluation metrics.
- Recording incomplete or uncertain evidence.
- Generating evaluation reports.
- Preserving the original imported records.

---

## 8. Relationships Between Entities

### 8.1 Simulation to Network Events

One simulation may correspond to multiple observed network events.

However, the relationship is not automatically one-to-one.

For example:

- One attempted action may produce several packets.
- Multiple attempted actions may be represented by aggregated network behavior.
- Some attempted packets may never be observed.
- A capture may miss traffic.

Purple Team establishes the relationship using available evidence.

### 8.2 Network Events to Alerts

One alert may reference multiple network events.

One event may contribute to multiple alerts if different detection rules identify different suspicious characteristics.

The `event_ids` field provides the relationship.

### 8.3 Simulation to Evaluation

One evaluation may analyze one simulation.

For the initial implementation, use one simulation per evaluation record.

Future versions may support batch evaluations covering multiple simulations.

### 8.4 Correlation Requirements

Purple Team should consider multiple characteristics:

- Timestamp proximity.
- Source and destination addresses.
- Source and destination ports.
- Transport protocol.
- Application protocol.
- Scenario information.
- Event patterns and counts.

No single characteristic should be treated as definitive proof of correlation.

The correlation result must preserve uncertainty when evidence is incomplete.

---

## 9. Schema Files and Repository Mapping

The JSON Schema files enforce the data structures defined in this document.

Expected repository structure:

```text
cybersentinel/
├── docs/
│   └── event-schema.md
│
└── schemas/
    ├── simulation.schema.json
    ├── network_event.schema.json
    ├── alert.schema.json
    └── evaluation.schema.json
```

Each JSON Schema file must define:

- Required fields.
- Field types.
- Allowed values.
- Nested object structures.
- Array item types.
- Identifier formats.
- Timestamp formats.
- Additional-field policy.

The Markdown document explains the meaning and relationships of the fields.

The JSON Schema files enforce their structure.

If a field definition changes, both this document and its corresponding JSON Schema must be reviewed.

---

## 10. Validation Requirements

All exported and imported records must be validated.

### 10.1 Structural Validation

Check that:

- Required fields exist.
- Values use the expected data types.
- Nested objects follow the defined structure.
- Arrays contain valid items.
- Enumerated values are supported.
- Identifiers follow the expected format.

### 10.2 Semantic Validation

Structural validity alone is not sufficient.

The application must also check logical relationships.

Examples:

- `ended_at` must not precede `started_at`.
- A packet length must not be negative.
- A port must be within the valid range.
- An alert must reference existing event records in the relevant dataset.
- An evaluation must reference an imported simulation.
- Evaluation metrics must be within their valid range.
- Duplicate identifiers must be detected.

### 10.3 Cross-File Validation

Some relationships cannot be checked using an individual JSON Schema.

For example:

- Whether an alert's `event_ids` exist in the imported network events.
- Whether an evaluation's `simulation_id` exists.
- Whether an evaluation's related alert IDs are available.

These checks must be implemented in application-level validation.

---

## 11. Schema Versioning

### 11.1 Initial Version

The initial schema version is:

```text
1.0
```

### 11.2 Versioning Rules

- Backward-compatible optional additions may be introduced through an agreed minor version update.
- Changes that alter existing field meanings or break compatibility require a major version update.
- Removed or renamed fields require a major version update.
- Unknown schema versions must not be silently accepted.

The project must document schema changes and update affected tests.

### 11.3 Change Approval

A schema change affecting multiple teams requires review and agreement from all affected teams.

No team should independently modify a shared schema and expect the other teams to adapt without discussion.

---

## 12. Data Privacy and Storage

The shared data model must minimize sensitive information.

Requirements:

- Do not store full packet payloads by default.
- Avoid recording credentials, tokens, and personal information.
- Store only metadata required for analysis.
- Restrict access to PCAP files.
- Do not commit sensitive runtime records to GitHub.
- Apply appropriate retention policies.

If additional protocol fields are needed later, their security and privacy implications must be reviewed.

---

## 13. Implementation Mapping

The shared data model should eventually be represented by Python models.

Suggested package structure:

```text
src/cybersentinel/shared/
├── __init__.py
├── models/
│   ├── __init__.py
│   ├── simulation.py
│   ├── network_event.py
│   ├── alert.py
│   └── evaluation.py
├── validation/
│   ├── __init__.py
│   └── schema_validator.py
└── constants.py
```

The models define the application-level representation of the data.

The JSON Schema files define the exchange format.

The two must remain consistent.

Teams should use the shared models and validators instead of creating conflicting versions of the same data structures.

---

## 14. Schema Review Checklist

Before implementation:

- [ ] Simulation Record fields are agreed upon.
- [ ] Network Event fields are agreed upon.
- [ ] Alert fields are agreed upon.
- [ ] Evaluation fields are agreed upon.
- [ ] Identifier conventions are agreed upon.
- [ ] Timestamp conventions are agreed upon.
- [ ] Event granularity is agreed upon.
- [ ] Protocol metadata conventions are agreed upon.
- [ ] Evaluation outcomes are agreed upon.
- [ ] Metric definitions are agreed upon.
- [ ] Schema versioning rules are agreed upon.

Before integration:

- [ ] All JSON Schema files exist.
- [ ] Each team uses the shared definitions.
- [ ] Exported records pass schema validation.
- [ ] Imported records pass structural validation.
- [ ] Cross-file relationships are validated.
- [ ] Invalid records are handled safely.
- [ ] Duplicate identifiers are detected.
- [ ] Sensitive data is minimized.

---

## 15. Conclusion

The event schema establishes a common data language for CyberSentinel.

Each subsystem has a distinct responsibility:

- Red Team records attempted simulation activity.
- Blue Team records observed network activity and detection results.
- Purple Team correlates those records and evaluates detection effectiveness.

The shared data model ensures that the three teams can exchange information without depending on one another's internal implementations.

**The data definitions in this document must be agreed upon before implementing the corresponding shared models and JSON Schema files.**




We're starting the Blue Team implementation. Before coding, let's treat the existing JSON Schema files in `schemas/` as the authoritative version 1.0 exchange contracts.

A few documentation inconsistencies need correction:
- Network endpoints use `ip`, not `ip_address`.
- DNS metadata uses `dns_query_name`, `dns_query_type`, and `dns_response_code`.
- Alert `evidence` is an array of objects, each requiring `description` and `event_ids`.

Please don't independently change shared schemas. Any structural changes must be discussed and agreed upon first.

Blue Team detection must use observed network traffic only. Red Team simulation manifests are reserved for Purple Team correlation.

We'll start with offline PCAP processing using Scapy, then implement live capture.
