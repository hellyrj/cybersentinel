# CyberSentinel — Communication Protocol

**Document:** Communication Protocol
**Project:** CyberSentinel — Purple Team Security Lab
**Status:** Draft for review
**Version:** 0.1
**Related documents:**
- `docs/architecture.md`
- `docs/threat-model.md`
- `docs/development-contract.md`
- `docs/event-schema.md`

---

## 1. Introduction

### 1.1 Purpose

This document defines how the Red, Blue, and Purple Teams communicate, exchange data, and coordinate their activities.

CyberSentinel is developed across two separate computers:

- Ubuntu — Red Team.
- Windows — Blue Team.

The Purple Team consumes the outputs of both subsystems to evaluate detection effectiveness.

Since the teams operate independently, they need a common communication protocol to ensure that their outputs are compatible and can be integrated reliably.

This document establishes:

1. Communication methods.
2. Data exchange formats.
3. File naming conventions.
4. Shared identifiers.
5. Timestamp requirements.
6. Data validation rules.
7. Error handling.
8. Integration and synchronization procedures.

### 1.2 Communication Principles

The communication protocol follows these principles:

- **Standardization:** All teams use agreed data formats.
- **Consistency:** Shared fields have the same meaning across implementations.
- **Traceability:** Exchanged records can be traced to their source.
- **Validation:** Incoming data must be validated before processing.
- **Independence:** Each team can develop its subsystem without depending on another team's internal implementation.
- **Security:** Exchanged data must be protected against accidental or unauthorized modification.
- **Extensibility:** The protocol should support future API-based communication without breaking the initial file-based approach.

---

## 2. Communication Architecture

### 2.1 Initial Communication Model

CyberSentinel will initially use **file-based communication**.

Each team produces structured files that another team can import.

The communication flow is:

1. Red Team executes a simulation.
2. Red Team exports a simulation manifest.
3. Blue Team captures and analyzes network traffic.
4. Blue Team exports normalized network events and alerts.
5. Purple Team imports the exported records.
6. Purple Team correlates the records and evaluates detection performance.

The teams do not need to run simultaneously.

### 2.2 Communication Diagram

```mermaid
flowchart TD
    R["Red Team — Ubuntu"]
    B["Blue Team — Windows"]
    P["Purple Team"]

    RM["Simulation Manifest"]
    NE["Network Events"]
    AL["Security Alerts"]

    RI["Red Import"]
    BI["Blue Import"]
    E["Correlation and Evaluation"]
    REP["Evaluation Report"]

    R --> RM
    B --> NE
    B --> AL

    RM --> RI
    NE --> BI
    AL --> BI

    RI --> E
    BI --> E
    E --> REP
```

### 2.3 Initial Communication Method

The initial exchange mechanism is manual file transfer.

Possible transfer methods include:

- A shared local folder.
- A USB storage device.
- A private file-sharing service.
- A secure transfer between the two computers.

GitHub will be used for source code, documentation, and shared schemas, not for exchanging live packet traffic or sensitive PCAP files.

### 2.4 Future Communication Method

After the file-based workflow is stable, the project may introduce API-based communication.

Possible future architecture:

- Red Team sends simulation metadata through an API.
- Blue Team exposes event and alert retrieval endpoints.
- Purple Team retrieves records from the other services.

This is a future extension, not a requirement for the initial implementation.

---

## 3. Shared Data Exchange Formats

All teams must use the agreed data formats.

### 3.1 Supported Formats

| Format | Purpose |
|---|---|
| JSON | Simulation manifests, network events, alerts, and evaluation results. |
| PCAP | Raw captured network traffic for offline analysis. |
| JSON Schema | Defines and validates the structure of exchanged JSON data. |
| CSV | Optional future format for exporting evaluation summaries. |

### 3.2 JSON Requirements

All exchanged JSON records must:

- Use UTF-8 encoding.
- Follow the corresponding shared JSON Schema.
- Include the required schema version.
- Use consistent field names.
- Represent timestamps in the agreed format.
- Avoid undocumented additional fields in required interfaces.

Example:

```json
{
  "schema_version": "1.0",
  "simulation_id": "sim-2026-001",
  "scenario_id": "TS-01",
  "status": "completed"
}
```

This is an illustrative example. The actual required fields are defined in the shared schemas.

### 3.3 Schema Ownership

The shared schemas are maintained in:

```text
schemas/
├── simulation.schema.json
├── network_event.schema.json
├── alert.schema.json
└── evaluation.schema.json
```

Schema changes must be reviewed by the affected teams before merging.

A change that affects multiple teams requires agreement from all affected teams.

Breaking changes require a schema version update and corresponding implementation updates.

---

## 4. Team Communication Contracts

Each subsystem has defined responsibilities as a data producer and consumer.

### 4.1 Red Team Communication

**Primary responsibility:** Produce simulation records.

The Red Team exports a simulation manifest after a simulation execution.

The manifest should contain information such as:

- Simulation identifier.
- Scenario identifier.
- Scenario description.
- Target information.
- Protocol.
- Start and end timestamps.
- Execution status.
- Attempted activity statistics.
- Execution errors, if any.
- Schema version.

The Red Team must not claim that packets reached the target merely because it attempted to send them.

The manifest records what the Red Team attempted and what its execution process reported.

**Output:**

```text
simulation_manifest.json
```

**Consumer:** Purple Team.

### 4.2 Blue Team Communication

**Primary responsibility:** Produce observed network evidence and detection results.

The Blue Team exports two primary data categories.

**A. Normalized network events**

These represent traffic actually observed by the collector or extracted from a PCAP file.

Possible information includes:

- Event identifier.
- Capture session identifier.
- Timestamp.
- Source and destination IP addresses.
- Source and destination ports.
- Transport protocol.
- Application protocol, when identifiable.
- Relevant network metadata.
- Parsing status.

**B. Security alerts**

These represent suspicious behavior identified by the Detection Engine.

Possible information includes:

- Alert identifier.
- Related event identifiers.
- Detection rule identifier.
- Detection rule version.
- Severity.
- Alert description.
- Detection timestamp.
- Evidence supporting the detection.

The Blue Team must make detection decisions using observed network evidence only.

It must not use Red Team manifests to influence detection decisions.

**Outputs:**

```text
network_events.json
alerts.json
```

**Consumer:** Purple Team.

### 4.3 Purple Team Communication

**Primary responsibility:** Produce evaluation results.

The Purple Team imports:

- Red Team simulation manifests.
- Blue Team normalized network events.
- Blue Team security alerts.

It correlates the records using shared identifiers and timestamps.

Its output may contain:

- Evaluation identifier.
- Related simulation identifier.
- Observed event counts.
- Related alert identifiers.
- Detection status.
- Evaluation metrics.
- Correlation confidence.
- Missing or invalid data warnings.
- Evaluation summary.

**Output:**

```text
evaluation_report.json
```

The Purple Team must preserve the distinction between:

- Activity attempted by Red.
- Activity observed by Blue.
- Activity detected by Blue.

These are different stages and must not be treated as equivalent.

---

## 5. Shared Identifiers

Shared identifiers allow records produced by different subsystems to be related.

The following identifiers are used throughout the project.

| Identifier | Purpose | Created by |
|---|---|---|
| `simulation_id` | Identifies one Red Team simulation execution. | Red Team |
| `scenario_id` | Identifies a predefined test scenario. | Project |
| `capture_session_id` | Identifies one Blue Team capture or PCAP-processing session. | Blue Team |
| `event_id` | Identifies one normalized network event. | Blue Team |
| `alert_id` | Identifies one security alert. | Blue Team |
| `rule_id` | Identifies a detection rule. | Blue Team |
| `evaluation_id` | Identifies one Purple Team evaluation. | Purple Team |

### 5.1 Identifier Requirements

- Identifiers must be unique within their defined scope.
- Identifiers must not be reused for different records.
- IDs should be generated automatically.
- UUIDs are recommended for runtime-generated identifiers.
- Scenario identifiers should remain stable across repeated executions of the same scenario.

### 5.2 Relationship Between Identifiers

One simulation can produce multiple observed events.

One observed event can contribute to a detection decision.

One alert can reference one or more related events.

One evaluation can analyze one or more simulations.

Illustrative relationship:

```mermaid
flowchart TD
    S["Simulation ID"]
    E1["Event 1"]
    E2["Event 2"]
    E3["Event 3"]
    A["Alert"]
    EV["Evaluation"]

    S --> E1
    S --> E2
    S --> E3

    E1 --> A
    E2 --> A

    S --> EV
    E1 --> EV
    E2 --> EV
    E3 --> EV
    A --> EV
```

The diagram illustrates logical correlation. It does not mean that Blue Team receives or trusts the Red Team's simulation identifier during detection.

Cross-team relationships are established later by Purple Team.

---

## 6. Timestamp Standard

Consistent timestamps are important because the Red and Blue Teams run on different computers.

### 6.1 Timestamp Format

All exchanged timestamps must use ISO 8601 format in UTC.

Example:

```text
2026-12-18T10:30:00.000Z
```

The `Z` indicates UTC.

Local machine time must not be used as the shared exchange format.

### 6.2 Required Timestamp Types

The project distinguishes between:

| Timestamp | Meaning |
|---|---|
| `started_at` | When a simulation or capture session started. |
| `ended_at` | When a simulation or capture session ended. |
| `captured_at` | When a packet was observed by the capture mechanism, when available. |
| `processed_at` | When the application processed a record. |
| `detected_at` | When a detection rule generated an alert. |
| `imported_at` | When another subsystem imported a file or record. |

The actual field names must follow the shared schemas.

### 6.3 Clock Synchronization

The Ubuntu and Windows computers should use synchronized system clocks.

Time synchronization reduces correlation errors during live experiments.

However, timestamps alone cannot prove that two records describe the same activity.

Purple Team must also consider identifiers, protocol information, addresses, ports, and other available evidence.

### 6.4 Timestamp Limitations

- Clock differences may affect event ordering.
- Packet capture timestamps may differ from processing timestamps.
- PCAP timestamps may originate from another machine.
- Missing timestamps must not be silently replaced with invented values.

Uncertain timestamp relationships should be documented in evaluation results.

---

## 7. File Naming and Directory Structure

### 7.1 Export Directory Convention

Each subsystem should use a separate export directory.

Suggested structure:

```text
exports/
├── red/
│   └── simulations/
│       └── sim-<simulation-id>/
│           └── simulation_manifest.json
│
├── blue/
│   └── captures/
│       └── <capture-session-id>/
│           ├── network_events.json
│           ├── alerts.json
│           └── capture_metadata.json
│
└── purple/
    └── evaluations/
        └── <evaluation-id>/
            └── evaluation_report.json
```

This is the logical export structure. Each subsystem may use its own local working directories internally.

### 7.2 File Naming Rules

- Use lowercase filenames.
- Use underscores between words.
- Include the relevant identifier in directory names.
- Avoid spaces in filenames.
- Use descriptive file names.
- Do not overwrite previous simulation or evaluation exports silently.

### 7.3 Sensitive File Handling

The following files must not be committed to GitHub by default:

- Raw PCAP files.
- SQLite databases.
- Runtime logs.
- Files containing credentials.
- Files containing sensitive network information.
- Local environment configuration.

Only approved sample data and non-sensitive fixtures may be committed.

---

## 8. Data Validation and Import Rules

Every subsystem must validate incoming data.

### 8.1 Red Team Validation

Before exporting a manifest:

- Validate required fields.
- Validate identifier formats.
- Validate timestamps.
- Validate the schema version.
- Ensure the execution status is valid.
- Ensure that the exported file is valid JSON.

### 8.2 Blue Team Validation

Before exporting network events and alerts:

- Validate event structure.
- Validate required network fields.
- Validate protocol values.
- Validate timestamps.
- Validate alert references.
- Ensure each alert uses an identifiable detection rule version.

### 8.3 Purple Team Validation

Before importing data:

1. Check whether the file exists.
2. Check the file extension.
3. Check the file size against configured limits.
4. Parse the JSON.
5. Validate the schema version.
6. Validate the JSON Schema.
7. Check required identifiers.
8. Check duplicate records.
9. Record import errors.
10. Continue only with valid records.

Invalid records must not silently enter the evaluation process.

### 8.4 Unknown Schema Versions

If a subsystem receives an unsupported schema version, it must reject the file or mark it as unsupported.

It must not guess the meaning of unknown fields.

Compatibility handling must be explicitly implemented and tested.

---

## 9. Data Integrity and Authenticity

File-based communication introduces the possibility of accidental or unauthorized modification.

The initial implementation should include basic integrity checks.

### 9.1 File Hashing

Exported JSON files may have SHA-256 hashes calculated when they are created.

The hash can later be recalculated to identify unexpected changes.

Example metadata:

```json
{
  "file_name": "simulation_manifest.json",
  "hash_algorithm": "SHA-256",
  "hash": "<calculated-sha256-value>"
}
```

This is an illustrative example, not a complete exchange schema.

### 9.2 Important Limitation

A hash stored beside a file does not prove who created the file.

If an attacker can modify both the file and its hash, the attacker can replace both.

Cryptographic signatures or another trusted authentication mechanism may be introduced later if stronger authenticity guarantees are required.

### 9.3 Original Record Preservation

Imported records should be preserved as received.

Purple Team should create its own derived evaluation records rather than silently modifying source manifests, events, or alerts.

---

## 10. Error Handling and Communication Failures

The communication process must handle missing, invalid, or incomplete data.

### 10.1 Common Failure Cases

| Failure | Expected handling |
|---|---|
| Missing export file | Report that the required input is unavailable. |
| Invalid JSON | Reject the file and record the parsing error. |
| Unsupported schema version | Reject or quarantine the file. |
| Missing required fields | Reject the invalid record. |
| Duplicate identifiers | Detect and report duplicates. |
| Corrupted PCAP | Report the capture-processing failure. |
| Missing related events | Mark the correlation as incomplete. |
| Timestamp mismatch | Record uncertainty in the evaluation. |
| Empty alert file | Treat as zero exported alerts only if the export is valid and complete. |

### 10.2 Error Reporting

Errors should include:

- Error identifier.
- Affected file or record.
- Error category.
- Short explanation.
- Processing timestamp.
- Whether processing continued or stopped.

Error reports must avoid including sensitive packet payloads or credentials.

### 10.3 Partial Processing

If a file contains multiple records and some are invalid, the importer may process valid records while reporting rejected records.

This behavior must be consistent and documented.

A partially processed import must never be reported as a completely successful import.

---

## 11. Integration Workflow

The following workflow defines how the three teams exchange data during an experiment.

### Step 1 — Prepare the Scenario

Red Team selects a predefined scenario and validates the authorized target.

A unique `simulation_id` is generated.

### Step 2 — Execute the Simulation

Red Team executes the scenario and records execution metadata.

The system records attempted activity and execution outcomes.

### Step 3 — Export the Simulation Manifest

Red Team validates and exports its manifest.

The manifest becomes an input to the Purple Team.

### Step 4 — Capture Network Traffic

Blue Team starts a capture session or loads an existing PCAP file.

The capture session receives a unique `capture_session_id`.

### Step 5 — Analyze Network Traffic

Blue Team parses packets, creates normalized events, extracts features, and evaluates detection rules.

Detection must remain independent of the Red Team manifest.

### Step 6 — Export Blue Team Results

Blue Team exports:

- Normalized network events.
- Security alerts.
- Capture session metadata.

### Step 7 — Import Records into Purple Team

Purple Team validates and imports all required files.

Invalid or incomplete inputs are reported.

### Step 8 — Correlate Records

Purple Team compares simulation records with observed network events and alerts.

Correlation must use multiple available characteristics rather than assuming timestamps alone are sufficient.

### Step 9 — Evaluate Detection

Purple Team evaluates what was attempted, observed, and detected.

It calculates the agreed metrics and records limitations.

### Step 10 — Generate the Evaluation Report

Purple Team exports a report using the shared evaluation schema.

The report should identify incomplete inputs and uncertainty.

---

## 12. Communication Security Requirements

The following rules apply to all teams:

1. Do not exchange credentials through exported data files.
2. Do not commit sensitive PCAP files to GitHub.
3. Validate all imported data.
4. Preserve the original exported records.
5. Use UTC timestamps.
6. Use shared identifiers consistently.
7. Do not assume an IP address proves device identity.
8. Do not treat attempted traffic as confirmed observed traffic.
9. Do not use simulation manifests in Blue Team detection logic.
10. Do not expose development APIs publicly.
11. Restrict access to exported files.
12. Record important import and export failures.

---

## 13. Future Communication Improvements

The initial file-based protocol provides a simple way to develop and integrate the subsystems independently.

Future versions may introduce:

### 13.1 API-Based Exchange

Allow subsystems to exchange structured records through authenticated API endpoints.

### 13.2 Automated Synchronization

Automatically transfer completed simulation manifests and Blue Team exports to the evaluation environment.

### 13.3 Digital Signatures

Sign exported records to provide stronger evidence of their origin and integrity.

### 13.4 Message Queue

Introduce a message broker if the project later requires continuous event streaming.

### 13.5 Centralized Evaluation

Allow Purple Team to retrieve data from both subsystems without manual file imports.

These improvements are outside the initial implementation scope.

---

## 14. Communication Protocol Review Checklist

Before implementation:

- [ ] File-based exchange is agreed upon.
- [ ] JSON is the shared structured data format.
- [ ] PCAP is the raw traffic exchange format.
- [ ] Shared identifiers are agreed upon.
- [ ] UTC timestamps are agreed upon.
- [ ] Export directory conventions are agreed upon.
- [ ] Schema validation requirements are agreed upon.
- [ ] Import error behavior is agreed upon.
- [ ] File integrity requirements are agreed upon.
- [ ] Sensitive file handling rules are agreed upon.

Before integration:

- [ ] Red Team exports valid simulation manifests.
- [ ] Blue Team exports valid network events.
- [ ] Blue Team exports valid alerts.
- [ ] Purple Team imports all required files.
- [ ] Invalid files are rejected safely.
- [ ] Duplicate records are handled consistently.
- [ ] Cross-team identifiers are preserved.
- [ ] Timestamp differences are considered.
- [ ] Evaluation reports identify incomplete inputs.

---

## 15. Conclusion

The communication protocol establishes a consistent way for the Red, Blue, and Purple Teams to exchange information.

The initial implementation uses file-based communication with JSON schemas and PCAP files.

All exchanged records must be validated, identifiable, and traceable.

Most importantly, the protocol preserves the independence of the three subsystems:

- Red records attempted simulation activity.
- Blue records observed network activity and detection results.
- Purple correlates and evaluates the evidence.

This separation is essential for producing meaningful and trustworthy security evaluations.

**This communication protocol must be reviewed and agreed upon before integration begins.**
