# CyberSentinel — Threat Model

**Status:** Current implementation assessment
**Scope:** Controlled local educational security lab

## 1. Purpose

This threat model identifies important assets, trust boundaries, misuse cases, implemented safeguards, and remaining limitations in CyberSentinel.

It is a qualitative engineering assessment, not a penetration-test report, formal risk certification, or guarantee that the application is secure.

Risk ratings are preliminary and should be revisited as the implementation and deployment environment change.

## 2. System scope

CyberSentinel includes:
- Red Team scenario configuration, target authorization, and traffic generation;
- Blue Team packet capture/PCAP processing, protocol parsing, stream handling, detection, and alerts;
- Purple Team correlation and evaluation;
- FastAPI backend and local demo orchestration;
- React/TypeScript dashboard;
- SQLite persistence;
- shared JSON Schema contracts;
- local PCAP, export, database, and configuration artifacts.

The intended environment is a controlled lab using explicitly authorized local targets. The API is intended to bind to loopback.

## 3. Security objectives

1. Prevent accidental simulation against unauthorized targets.
2. Keep Red Team execution bounded and predefined.
3. Preserve Blue Team detection independence.
4. Treat packets, PCAPs, imported JSON, and API input as untrusted.
5. Preserve evidence links between alerts and observed events.
6. Minimize sensitive data collection and retention.
7. Prevent local runtime data and secrets from entering source control.
8. Avoid exposing the development API to untrusted networks.
9. Report incomplete observation and evaluation honestly.

## 4. Assets

| Asset | Why it matters |
|---|---|
| Authorization configuration | Defines permitted simulation targets |
| Scenario configurations | Control what traffic can be generated |
| PCAP files | May contain sensitive network metadata or payloads |
| Network events | Describe observed activity |
| Alerts and evidence | Support detection and investigation |
| Simulation and evaluation records | Support reproducibility and assessment |
| SQLite database | Stores application records |
| API and dashboard | Expose and operate project functionality |
| Source code and schemas | Define system behavior and exchange contracts |
| Credentials and local secrets | Must not be disclosed or committed |

## 5. Trust boundaries

### 5.1 Red Team to target

The simulator sends network traffic to an authorized target. A configuration error or validation bypass could direct traffic elsewhere.

### 5.2 Packet input to Blue Team

PCAP files and live packets are untrusted. Malformed, truncated, unusual, or high-volume traffic may cause parser errors, resource exhaustion, or misleading records.

### 5.3 Red Team data to Purple Team

Simulation records are evaluation input. They must not cross into the Blue Team detection decision path.

### 5.4 Blue Team records to Purple Team

Events and alerts are used for correlation. Invalid references, incomplete captures, duplicate identifiers, or inconsistent timestamps can undermine evaluation.

### 5.5 Browser to API

The frontend communicates with the local API. If the API is exposed beyond localhost, unauthorized users may be able to invoke demo operations or access project data because API authentication is not implemented.

### 5.6 Runtime files to Git

Local authorization files, PCAPs, databases, exports, and logs may contain sensitive information. They must remain outside version control unless sanitized for use as test fixtures.

## 6. Threats and mitigations

| Threat | Potential impact | Current safeguards | Remaining limitation |
|---|---|---|---|
| Unauthorized target configuration | Traffic sent to an unintended host | Target validator, explicit authorization file, configured network restrictions, protocol/port validation | Correctness of local authorization data still matters; review configuration before use |
| Scenario misuse or excessive traffic | Service disruption or unintended load | Predefined scenarios and bounded attempt/rate/duration settings | Limits are application-level safeguards, not a general network safety guarantee |
| Malformed PCAP or packet input | Parser failure, incorrect events, resource use | Structured parsing, validation, and tests | No claim of exhaustive parser fuzzing or hardened hostile-file sandbox |
| TCP reassembly edge cases | Incorrect stream reconstruction or missed detections | Directional stream state, buffering and overlap handling, unit tests | Complex real-world traffic may expose additional edge cases |
| Detection influenced by simulation knowledge | False confidence in detection effectiveness | Explicit architectural rule: manifests are reserved for Purple Team | Must be preserved in future refactors and integration tests |
| Invalid or inconsistent exchange records | Incorrect correlation or evaluation | JSON Schema validation and exchange integrity checks | Cross-file semantic checks remain application responsibilities |
| Sensitive PCAP or database committed | Data exposure | Git ignore rules for runtime artifacts | Contributors must inspect staging before commits |
| API exposed to untrusted network | Unauthorized access or demo invocation | Default localhost binding | No API authentication or authorization |
| Cross-origin browser requests | Unwanted browser access | Restricted development CORS origins | CORS is not authentication and does not protect direct API clients |
| API abuse or request flooding | Resource exhaustion | Local-only intended deployment | General API rate limiting is not implemented |
| Demo job memory growth or loss | Resource growth or lost job state | Single process-local worker model | Jobs are in-memory, not durable; retention is limited by process lifetime |
| Exception detail disclosure | Internal implementation information exposed | Development error handling | API may return exception text; not suitable for untrusted deployment |
| Clock differences | Incorrect correlation or latency calculation | UTC timestamps in shared records | Multi-host live experiments require clock synchronization |
| Packet visibility gaps | False missed-detection conclusions | Offline PCAP workflow and explicit evaluation outcomes | Live capture sees only traffic visible to the chosen interface |

## 7. Implemented controls

The following controls are present in the current design/implementation and should be verified again after relevant changes:

- Red Team target validation against an explicit authorization configuration.
- Predefined, bounded scenario configurations.
- Fixed local demo scenarios and local test services.
- Demo orchestration using fixed scenario paths and controlled capture configuration.
- Process invocation without shell command interpolation (`shell=False`) in the demo runner.
- Local API binding to `127.0.0.1` in the documented run configuration.
- JSON Schema validation for shared records.
- Exchange integrity checks.
- Evidence references from alerts to network events.
- Git ignore rules for local authorization configuration and runtime artifacts.
- Tests for packet parsing, protocol parsing, DNS/HTTP parsing, TCP reassembly, and pipeline behavior.

This list is not a claim of a comprehensive security audit.

## 8. Controls not currently implemented

Do not claim these as completed security features:

- API authentication or user authorization;
- general API rate limiting;
- role-based access control;
- durable, bounded demo job queue and retention;
- comprehensive security audit logging;
- digital signatures or authenticated exchange of exported files;
- production-grade secret management;
- hardened public or multi-user deployment;
- comprehensive PCAP sandboxing and fuzz testing;
- guaranteed packet visibility on arbitrary network topologies.

These may be considered before any deployment beyond a local educational environment.

## 9. Operational restrictions

- Keep FastAPI bound to `127.0.0.1`.
- Do not expose the service through a public interface, reverse proxy, tunnel, or untrusted LAN.
- Use only systems and ports explicitly authorized for the lab.
- Review authorization configuration before every new target setup.
- Do not run unrestricted simulations.
- Do not commit local authorization files, PCAPs, databases, exports, or secrets.
- Restrict access to captures because even metadata can reveal sensitive information.
- Do not run the entire application with elevated privileges solely for packet capture.
- Keep one Uvicorn worker while demo state is process-local.

## 10. Evaluation integrity

Purple Team results are meaningful only if the data sources remain independent.

- Red Team records attempted activity and local send outcomes.
- Blue Team records what it observed and what its detection rules identified.
- Purple Team compares the two after Blue Team processing.

An activity that was not observed is not automatically a detection failure. Possible causes include traffic not being delivered, capture visibility, packet loss, filtering, parser limitations, or incomplete input. Evaluation reports must preserve these limitations.

A successful local send does not prove network delivery. A captured packet does not necessarily prove a complete connection. One alert may reference many events.

## 11. Risk assessment

Risk ratings should be assigned in the context of the intended local lab. The most significant deployment risk is exposing an unauthenticated API outside localhost. The most significant data risk is mishandling PCAPs or local runtime records. The most significant evaluation risk is allowing Red Team knowledge to influence Blue Team detection or overstating what the capture proves.

These are qualitative priorities, not measured probabilities or formal residual-risk scores.

## 12. Review checklist

### Before running a simulation
- [ ] Confirm the target is owned or explicitly authorized.
- [ ] Review the local authorization file.
- [ ] Confirm the scenario ID, protocol, port, and configured limits.
- [ ] Confirm the target is the intended local lab service.

### Before processing a PCAP
- [ ] Confirm the capture source and authorization.
- [ ] Treat the file as untrusted input.
- [ ] Avoid retaining unnecessary payload data.
- [ ] Keep sensitive captures outside Git.

### Before starting the API
- [ ] Bind to `127.0.0.1`.
- [ ] Use one worker while jobs are process-local.
- [ ] Do not expose the API to untrusted networks.
- [ ] Remember that CORS does not provide authentication.

### Before publishing changes
- [ ] Inspect `git status` and staged files.
- [ ] Confirm no secrets, local authorization files, PCAPs, databases, or private exports are included.
- [ ] Confirm shared schemas were not changed without agreement.
- [ ] Update this threat model when implementation or deployment boundaries change.

## 13. Reassessment

Revisit this document when adding live multi-host deployment, authentication, new demo scenarios, new packet parsers, external integrations, or additional data retention. Distinguish implemented safeguards from recommendations in every revision.
