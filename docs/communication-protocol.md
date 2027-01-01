# CyberSentinel — Communication Protocol

**Status:** Current workflow and exchange rules
**Shared contract version:** 1.0

## 1. Purpose

This document explains how CyberSentinel components exchange records and how the three team responsibilities remain separated.

The current application combines local API-driven demonstrations with structured records and persistent data. JSON Schema files in `schemas/` remain the authoritative version 1.0 contracts for shared records.

## 2. Current communication model

CyberSentinel is currently an integrated local application:
- The React/TypeScript dashboard communicates with the FastAPI backend over localhost.
- The API exposes dashboard data and starts supported TCP, DNS, and HTTP demonstrations.
- The demonstration workflow coordinates Red Team execution, Blue Team traffic observation and analysis, and Purple Team evaluation.
- Structured records are validated against the shared JSON Schemas and stored/handled by the application.

File-based JSON and PCAP artifacts remain useful for offline analysis, reproducibility, test fixtures, and exchange between independently operated environments. They are not the only communication mechanism in the current integrated application.

The original plan for two computers (Ubuntu Red Team and Windows Blue Team) is historical collaboration context, not a requirement of the current local integrated deployment.

## 3. Team boundaries

### Red Team

Produces controlled traffic and a simulation record describing its execution. It must validate the target against explicit authorization.

### Blue Team

Consumes observed traffic from PCAP processing or packet capture. It produces normalized network events and alerts. It must not consume Red Team manifests or scenario labels as detection input.

### Purple Team

Consumes the Red Team simulation record and Blue Team events and alerts for correlation and evaluation. It does not change the original execution or observation records and must not influence Blue Team detection.

## 4. Shared record producers and consumers

| Record | Producer | Consumer | Purpose |
|---|---|---|---|
| Simulation | Red Team | Purple Team | Describe attempted activity and local execution result |
| Network event | Blue Team | Purple Team and application storage/API | Describe observed traffic |
| Alert | Blue Team | Purple Team and application storage/API | Describe a detection supported by event evidence |
| Evaluation | Purple Team | Application storage/API and dashboard | Describe correlation and detection assessment |

Blue Team may use its own packet-derived intermediate state, parsed events, stream state, and detection configuration. It must not use the simulation record to decide what to detect.

## 5. API workflow

The local FastAPI service exposes:
- `GET /api/health`
- `GET /api/overview`
- `GET /api/simulations`
- `GET /api/events`
- `GET /api/alerts`
- `GET /api/evaluations`
- `POST /api/demos/{demo_type}`
- `GET /api/demos/{job_id}`

The demo endpoint supports the predefined TCP, DNS, and HTTP demo types. The POST request starts a job; the GET request retrieves its current state/result.

Demo jobs are stored in process memory. Run a single Uvicorn worker for this implementation. Job state is not a durable distributed queue and may be lost when the backend process restarts.

The frontend retrieves data using the API. It does not currently receive a WebSocket event stream.

## 6. Shared JSON contracts

The shared contract files are:
- `schemas/simulation.schema.json`
- `schemas/network_event.schema.json`
- `schemas/alert.schema.json`
- `schemas/evaluation.schema.json`

They define the exchange format, required fields, types, enumerations, and additional-property policy.

Important field conventions:
- Endpoint objects use `ip`.
- DNS metadata uses `dns_query_name`, `dns_query_type`, and `dns_response_code`.
- Alert `evidence` is a nonempty array. Each item requires `description` and `event_ids`.
- Evaluation records contain exactly one `simulation_id`.
- Shared timestamps are UTC ISO 8601 values ending in `Z`.

Application-specific database columns, API response wrappers, internal error details, capture metadata, and job-state fields are not automatically shared schema fields. Do not add them to shared records unless the contract is deliberately revised.

## 7. Identifiers and timestamps

The schemas define UUID identifiers for runtime records. `scenario_id` uses the project scenario identifier convention, such as `TS-01`.

Shared timestamp fields are:
- Simulation: `started_at`, `ended_at`
- Network event: `observed_at`, optional `processed_at`
- Alert: `detected_at`
- Evaluation: `evaluated_at`

`captured_at` and `imported_at` are not fields in the current shared schemas. Internal timestamps may exist, but must not be represented as shared contract properties without an agreed change.

## 8. Validation and exchange integrity

Producers should validate outgoing records. Consumers should validate incoming records. Structural validation uses JSON Schema. Cross-record checks are application responsibilities.

Cross-record checks include:
- alert event references resolve to available events;
- evaluation simulation references resolve to an available simulation;
- evaluation alert references resolve to available alerts;
- identifiers are not duplicated unexpectedly;
- timestamps, counts, and metric values are logically consistent.

Exchange validation may also check file integrity, such as checksums, where the exchange workflow uses them. A checksum confirms file consistency; it does not authenticate the sender or prove that the data is truthful.

## 9. File-based workflow

For offline collaboration or PCAP analysis, a contributor may:
1. create a controlled capture;
2. provide the PCAP to the Blue Team through an approved local transfer method;
3. process it without supplying Red Team manifest data to the detection stage;
4. export Blue Team events and alerts;
5. provide the simulation record, events, and alerts to Purple Team evaluation.

Do not commit raw captures, credentials, local authorization files, or runtime databases to GitHub. Use sanitized fixtures for repository tests.

## 10. Current local demo workflow

The integrated Demo Center starts a predefined demo through the API. The controlled workflow coordinates local test services, Red Team scenario execution, Blue Team observation and detection, and Purple Team evaluation.

This is an application orchestration workflow, not a claim that Red and Blue are separate network services exchanging live manifests. The Red Team record remains evaluation input; it must not be fed into Blue Team detection.

## 11. Error handling

Invalid configurations and malformed records should be rejected rather than silently coerced. Failed capture or processing must not be reported as a successful observation. A demo job failure should remain distinguishable from a completed run with zero observations.

Current API error details are development-oriented and may include exception text. Do not expose the service to untrusted clients.

## 12. Security and privacy

- Keep the API bound to `127.0.0.1`.
- The API does not currently implement authentication.
- CORS is not an access-control substitute.
- Use only explicitly authorized lab targets.
- Minimize retained packet metadata and do not retain full payloads by default.
- Keep local runtime artifacts out of version control.
- Do not treat a checksum as a digital signature or sender authentication.

## 13. Change control

Shared schemas are version 1.0 and authoritative. Any structural change must be discussed and agreed upon by affected contributors before implementation. The change must be reflected consistently in the schema, documentation, application models, validators, examples, and tests.
