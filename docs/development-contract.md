# CyberSentinel — Development Contract

**Status:** Current implementation conventions
**Shared schema version:** 1.0

## 1. Purpose

This document defines development boundaries and collaboration rules for the current CyberSentinel repository. It records the responsibilities that must remain stable as implementation and maintenance continue.

It is not a claim that every proposed module or workflow from the original project plan was implemented exactly as designed.

## 2. Project structure and responsibilities

CyberSentinel is maintained as one repository with logically separated subsystems.

| Area | Responsibility |
|---|---|
| Red Team | Authorized scenario execution, bounded traffic generation, simulation records |
| Blue Team | Packet input/capture, parsing, normalization, TCP stream handling, detection, alerts |
| Purple Team | Correlation, evaluation outcomes, metrics, limitations |
| API | Local application endpoints and demo orchestration |
| Frontend | Dashboard and user interaction |
| Shared | Schema validation, shared contracts, common utilities |
| Tests | Unit, integration, schema, and pipeline verification |

The actual source tree is authoritative for the current module layout. Logical responsibilities do not imply that each responsibility has a dedicated independent service or Python module.

## 3. Non-negotiable architectural boundaries

### 3.1 Red Team

- Execute only predefined, bounded scenarios.
- Validate target authorization before sending traffic.
- Record attempted actions and local send outcomes accurately.
- Do not claim that successful local sends prove destination delivery.
- Do not implement Blue Team detection or Purple Team evaluation.

### 3.2 Blue Team

- Base detection only on observed traffic and Blue Team-owned configuration.
- Do not read Red Team manifests, scenario labels, expected counts, or simulation outcomes during detection.
- Preserve packet/event evidence and event identifiers.
- Distinguish packets, streams, connections, alerts, and scenarios.
- Do not claim that a packet observation proves a complete connection.

### 3.3 Purple Team

- Consume simulation records, network events, and alerts for evaluation.
- Preserve uncertainty and document limitations.
- Do not rewrite Red Team or Blue Team source records.
- Do not feed evaluation knowledge back into Blue Team detection for the same run.

## 4. Shared schema contract

The files in `schemas/` are authoritative version 1.0 exchange contracts:
- `simulation.schema.json`
- `network_event.schema.json`
- `alert.schema.json`
- `evaluation.schema.json`

Do not independently modify these files. A structural change must be proposed, discussed, and agreed upon by affected contributors before changing the schema. An agreed change must update all dependent documentation, code, validation, examples, and tests.

Code and documentation must use the existing contract field names and structures, including:
- endpoint property `ip`;
- DNS metadata `dns_query_name`, `dns_query_type`, `dns_response_code`;
- alert `evidence` as an array of objects requiring `description` and `event_ids`;
- one `simulation_id` per evaluation record.

## 5. Implementation practices

- Prefer small components with explicit responsibilities.
- Keep platform-specific capture behavior separate from protocol parsing and detection logic.
- Validate external input at boundaries.
- Treat packet contents and imported files as untrusted input.
- Preserve source timestamps and distinguish them from processing timestamps.
- Avoid silently replacing missing values with invented defaults.
- Keep detection rules explainable and attach supporting event evidence.
- Keep runtime data out of source control.
- Add or update tests when behavior changes.
- Do not weaken tests merely to make a change pass.

## 6. Blue Team processing guidance

The initial analysis path is offline PCAP processing. Live capture is a separate operational capability with platform and network visibility requirements.

When modifying packet processing:
- test valid, malformed, truncated, and incomplete packets where relevant;
- test protocol parsing independently from detection;
- test TCP reassembly for ordering, sequence wraparound, retransmission/overlap, and connection lifecycle edge cases;
- preserve event IDs and capture-session identity;
- do not use Red Team manifests to fill gaps in observed packet data;
- ensure detection output references actual observed event IDs.

## 7. Red Team safety requirements

- Require an explicit authorization configuration.
- Validate target identity, address, protocol, and port.
- Keep scenarios bounded by configured attempt, rate, and duration limits.
- Prefer fixed local demo targets and services.
- Do not add arbitrary command execution or unrestricted external targets.
- Keep local authorization configuration out of Git; commit only safe example templates.

## 8. API and frontend constraints

The current backend is intended to bind to `127.0.0.1`. It has no authentication layer. Do not expose it to untrusted networks.

The demo job implementation stores state in process memory and expects one application worker. Do not introduce multiple workers without replacing or redesigning that job-state mechanism.

The frontend currently fetches data through HTTP endpoints; do not describe it as a WebSocket-based real-time stream unless that capability is implemented and tested.

## 9. Testing expectations

Run the relevant focused tests during development, then the full backend suite before a final integration claim.

Backend:

```bash
source .venv/bin/activate
pytest
```

Frontend:

```bash
cd frontend
npx tsc --noEmit
npm run lint
npm run build
```

For changes to shared records, validate representative records against the authoritative JSON Schemas and test cross-record references.

Report actual test output and the commit/revision tested. Do not reuse old test counts as evidence for a new revision.

## 10. Git and collaboration

The repository is a monorepo. Keep commits focused and messages descriptive. Review changes to shared contracts and team boundaries before merging or integrating them.

The project has used the `main` branch during development; a branch/pull-request workflow may be adopted where useful, but documentation must not imply that every historical change followed that workflow.

Never commit:
- local authorization files;
- credentials, tokens, or API keys;
- raw PCAP captures containing sensitive data;
- local databases and transient exports;
- virtual environments, caches, or build artifacts.

Use sanitized, deterministic fixtures for tests and demonstrations.

## 11. Current implementation versus planned work

Current implementation includes an integrated local API/dashboard workflow, Red Team scenarios, Blue Team packet processing components, Purple Team evaluation, and TCP/DNS/HTTP demonstrations.

Possible future work includes stronger API authentication and authorization, durable demo-job storage, rate limiting, more extensive audit logging, additional protocol support, richer evaluation reporting, and validated live-capture deployment.

Do not present these future items as completed controls or features.

## 12. Final review checklist

Before accepting a change, verify:

- [ ] Team responsibility boundaries remain intact.
- [ ] Blue Team detection uses observed traffic only.
- [ ] Red Team authorization and scenario limits remain enforced.
- [ ] Shared schema version 1.0 contracts remain unchanged unless an agreed revision exists.
- [ ] Exported records validate against the schemas.
- [ ] Event and alert evidence references are valid.
- [ ] Failure and inconclusive states are not reported as successful detection.
- [ ] Tests cover the changed behavior.
- [ ] Runtime artifacts and secrets are not staged.
- [ ] Documentation describes implemented behavior accurately.
- [ ] API exposure and privilege implications have been considered.
