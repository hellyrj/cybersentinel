# CyberSentinel — Development Contract

**Document:** Development Contract
**Project:** CyberSentinel — Purple Team Security Lab
**Status:** Draft for review
**Version:** 0.1
**Related documents:**
- `docs/architecture.md`
- `docs/threat-model.md`
- `docs/communication-protocol.md`
- `docs/event-schema.md`

---

## 1. Purpose

This document defines the development rules, responsibilities, collaboration procedures, and technical agreements that all CyberSentinel contributors must follow.

CyberSentinel is developed collaboratively by three teams:

- Red Team — Ubuntu.
- Blue Team — Windows.
- Purple Team — Evaluation.

Although each team develops its own subsystem, all three must produce compatible components that work together as one system.

The purpose of this contract is to prevent:

- Conflicting implementations.
- Incompatible data formats.
- Unclear component responsibilities.
- Unnecessary dependencies between teams.
- Integration failures.
- Unreviewed changes to shared interfaces.
- Security weaknesses caused by inconsistent development practices.

This contract defines how the teams collaborate, not how every internal component must be implemented.

---

## 2. Development Principles

All contributors must follow these principles.

### 2.1 Independent Development

Each team owns its subsystem and is responsible for implementing and testing its internal components.

A team must not directly depend on another team's internal implementation.

### 2.2 Contract-Based Integration

Teams communicate through documented interfaces and shared data schemas.

A team should need to understand another team's input and output formats, not its internal source code.

### 2.3 Shared Ownership of Contracts

Shared schemas, architecture documents, and communication protocols affect all teams.

Changes to these shared resources must be reviewed before implementation.

### 2.4 Incremental Development

Development should happen in small, testable increments.

A component should be implemented, tested, and reviewed before the next dependent component is built.

### 2.5 Security by Design

Security requirements from `docs/threat-model.md` apply throughout development.

Testing must remain within the authorized environment.

### 2.6 Documentation

Every important interface, configuration option, and architectural decision must be documented.

Documentation should describe actual system behavior rather than intended but unimplemented functionality.

---

## 3. Team Responsibilities and Code Ownership

### 3.1 Red Team — Ubuntu

**Primary responsibility:** Controlled network activity generation.

The Red Team owns:

| Component | Responsibility |
|---|---|
| Scenario Manager | Defines and manages simulation scenarios. |
| Target Validator | Validates authorized testing targets. |
| Traffic Simulator | Generates controlled TCP, DNS, and HTTP activity. |
| Simulation Logger | Records simulation execution details. |
| Manifest Exporter | Produces structured simulation manifests. |

The Red Team must:

1. Implement authorized scenario execution.
2. Validate targets before generating traffic.
3. Record simulation execution results.
4. Produce manifests matching the shared simulation schema.
5. Test scenarios independently.
6. Document scenario configurations and expected behavior.
7. Report any changes that affect shared data contracts.

The Red Team must not:

- Access Blue Team internal detection logic.
- Modify Blue Team alerts or events.
- Claim that an activity was detected.
- Use Purple Team evaluation results to alter execution records.
- Generate traffic against unauthorized targets.

### 3.2 Blue Team — Windows

**Primary responsibility:** Independent network monitoring and detection.

The Blue Team owns:

| Component | Responsibility |
|---|---|
| Network Collector | Receives PCAP or live network traffic. |
| Protocol Parser | Extracts TCP, DNS, and HTTP information. |
| Event Normalizer | Converts parsed information into standard events. |
| Connection Tracker | Correlates related network packets and connections. |
| Feature Extractor | Calculates behavioral features. |
| Detection Engine | Identifies suspicious network behavior. |
| Alert Manager | Generates structured security alerts. |
| Event Store | Stores normalized events and alerts. |
| API and Export Service | Exposes and exports Blue Team results. |

The Blue Team must:

1. Implement offline PCAP processing first.
2. Keep core processing logic independent of the operating system.
3. Treat captured traffic as untrusted input.
4. Produce normalized network events matching the shared schema.
5. Generate alerts with supporting evidence.
6. Store relevant information using the agreed database design.
7. Test parsing and detection independently.
8. Document detection rules and their behavior.
9. Report changes that affect shared data contracts.

The Blue Team must not:

- Access Red Team manifests during detection.
- Depend on Red Team scenario labels.
- Assume that every captured packet represents an attack.
- Claim that an event was detected without supporting evidence.
- Modify Red Team simulation records.
- Allow Purple Team evaluation results to directly change detection decisions.

### 3.3 Purple Team — Evaluation

**Primary responsibility:** Correlation and defensive effectiveness evaluation.

The Purple Team owns:

| Component | Responsibility |
|---|---|
| Simulation Importer | Imports Red Team manifests. |
| Event Importer | Imports Blue Team network events. |
| Alert Importer | Imports Blue Team alerts. |
| Event Correlator | Identifies relationships between datasets. |
| Detection Evaluator | Evaluates detection outcomes. |
| Metrics Calculator | Calculates performance metrics. |
| Investigation Analyzer | Investigates missed or incorrect detections. |
| Report Generator | Produces evaluation reports. |

The Purple Team must:

1. Validate imported data.
2. Follow the shared schemas.
3. Correlate simulation records with observed events and alerts.
4. Distinguish unobserved activity from undetected activity.
5. Use documented metric definitions.
6. Preserve the original imported records.
7. Explain evaluation results.
8. Test evaluation logic independently.

The Purple Team must not:

- Modify original Red Team manifests.
- Modify original Blue Team events or alerts.
- Influence Blue Team detection.
- Assume every simulation must generate an alert.
- Treat timestamps alone as proof of correlation.

---

## 4. Shared Responsibilities

Some parts of the project affect all three teams.

These responsibilities are shared.

| Shared resource | Responsibility |
|---|---|
| `schemas/` | Define and maintain data contracts. |
| `docs/` | Maintain project documentation. |
| `src/cybersentinel/shared/` | Maintain reusable shared functionality. |
| `tests/` | Maintain shared test fixtures and integration tests. |
| `.github/` | Maintain collaboration and development workflows. |
| `pyproject.toml` | Maintain project dependencies and tooling configuration. |
| `README.md` | Maintain project setup and usage instructions. |

Changes to shared resources must be communicated to all affected teams.

No team should silently change a shared interface and expect the other teams to adapt automatically.

---

## 5. Repository Structure

The project uses one GitHub monorepository.

The repository is organized by responsibility.

```text
cybersentinel/
│
├── .github/
│
├── docs/
│   ├── architecture.md
│   ├── threat-model.md
│   ├── development-contract.md
│   ├── communication-protocol.md
│   └── event-schema.md
│
├── schemas/
│   ├── simulation.schema.json
│   ├── network_event.schema.json
│   ├── alert.schema.json
│   └── evaluation.schema.json
│
├── src/
│   └── cybersentinel/
│       ├── __init__.py
│       │
│       ├── red_team/
│       │
│       ├── blue_team/
│       │
│       ├── purple_team/
│       │
│       └── shared/
│
├── tests/
│   ├── unit/
│   ├── integration/
│   └── fixtures/
│
├── scripts/
│
├── README.md
├── pyproject.toml
└── .gitignore
```

The structure may evolve as components are implemented, but the separation between teams must remain clear.

### 5.1 Package Ownership

- Red Team source code belongs in `src/cybersentinel/red_team/`.
- Blue Team source code belongs in `src/cybersentinel/blue_team/`.
- Purple Team source code belongs in `src/cybersentinel/purple_team/`.
- Shared utilities belong in `src/cybersentinel/shared/`.

A team must not place its implementation inside another team's package.

---

## 6. Interface and Data Exchange Rules

### 6.1 Shared Data Formats

The teams must exchange structured JSON data.

The following shared schemas define the initial contracts:

| Schema | Producer | Consumer |
|---|---|---|
| `simulation.schema.json` | Red Team | Purple Team |
| `network_event.schema.json` | Blue Team | Purple Team |
| `alert.schema.json` | Blue Team | Purple Team |
| `evaluation.schema.json` | Purple Team | Users and other consumers |

### 6.2 Producer Responsibilities

A producer is the component responsible for creating and exporting data.

The producer must:

- Follow the relevant schema.
- Include required fields.
- Use documented field types.
- Include stable identifiers.
- Use UTC timestamps.
- Validate output before export.
- Document optional fields.
- Avoid introducing undocumented fields that change the meaning of existing fields.

### 6.3 Consumer Responsibilities

A consumer is the component responsible for receiving and processing data.

The consumer must:

- Validate incoming data.
- Reject invalid or unsupported records safely.
- Handle missing optional fields.
- Avoid assuming fields exist unless the schema requires them.
- Preserve original identifiers.
- Report validation errors clearly.

### 6.4 Contract Changes

If a team needs to change a shared schema:

1. Identify the reason for the change.
2. Describe which fields or behaviors will change.
3. Identify affected producers and consumers.
4. Discuss the change with affected teams.
5. Update the schema and documentation.
6. Update validation tests.
7. Obtain agreement before merging the change.
8. Update affected implementations.

A shared contract must not be changed unilaterally.

### 6.5 Schema Versioning

The project should use explicit schema versions.

A schema change that breaks compatibility must be treated as a breaking change.

The team must not silently reinterpret an existing field.

For example, changing a timestamp from packet-capture time to processing time changes its meaning even if the field remains named `timestamp`.

Such a change must be documented and reviewed.

---

## 7. Dependency Rules

The following dependency boundaries are mandatory.

### 7.1 Red Team

May depend on:

- Shared schemas.
- Shared validation utilities.
- Shared configuration utilities.

Must not depend on:

- Blue Team internal modules.
- Purple Team evaluation modules.

### 7.2 Blue Team

May depend on:

- Shared schemas.
- Shared validation utilities.
- Shared configuration utilities.

Must not depend on:

- Red Team simulation modules.
- Red Team manifests during detection.
- Purple Team evaluation modules.

### 7.3 Purple Team

May depend on:

- Shared schemas.
- Shared validation utilities.
- Its own evaluation modules.

May consume:

- Exported Red Team manifests.
- Exported Blue Team events.
- Exported Blue Team alerts.

Must not directly modify the original data produced by Red or Blue.

### 7.4 Shared Package

The shared package must contain reusable functionality rather than team-specific behavior.

Examples:

- Common data validation.
- Shared constants.
- Common timestamp utilities.
- Shared configuration helpers.

It must not become a place where all three teams place unrelated code.

---

## 8. Git and Collaboration Workflow

### 8.1 Main Branch

The `main` branch represents the stable integrated project.

Direct development on `main` should be avoided.

Changes should be developed in separate branches and merged after review.

### 8.2 Branch Naming

Use descriptive branch names.

Recommended patterns:

```text
feature/red-scenario-manager
feature/blue-packet-parser
feature/purple-event-correlator

fix/blue-dns-parser
fix/red-target-validation

docs/update-architecture
docs/update-data-contract

test/blue-parser-tests
```

### 8.3 Commit Messages

Commit messages should explain what changed.

Recommended format:

```text
<type>: <short description>
```

Examples:

```text
feat: add TCP simulation scenario
feat: implement DNS packet parser
fix: reject invalid simulation targets
test: add HTTP parser fixtures
docs: define alert data contract
refactor: separate packet parsing from normalization
```

Suggested types:

- `feat` — New functionality.
- `fix` — Bug fix.
- `test` — Test changes.
- `docs` — Documentation changes.
- `refactor` — Internal restructuring.
- `chore` — Maintenance and configuration.

### 8.4 Pull Requests

Before merging into `main`, a contributor should:

1. Push their development branch.
2. Open a pull request.
3. Describe the purpose of the changes.
4. Identify affected components.
5. Include relevant tests.
6. Explain any shared interface changes.
7. Request review from the affected team or contributor.
8. Address review feedback.
9. Merge only after the required checks pass.

Changes to shared schemas or architecture require review from all affected teams.

### 8.5 Avoiding Conflicts

Contributors should:

- Avoid editing the same files unnecessarily.
- Communicate before modifying shared resources.
- Pull recent changes before starting work.
- Keep branches focused.
- Avoid committing generated files and local runtime data.
- Resolve merge conflicts carefully rather than blindly accepting one version.

---

## 9. Coding Standards

All contributors should follow consistent development practices.

### 9.1 Python

- Use supported Python syntax.
- Follow PEP 8 style conventions.
- Use descriptive variable and function names.
- Add type hints to public functions.
- Use docstrings for important modules and public interfaces.
- Keep functions focused on one responsibility.
- Handle exceptions explicitly.
- Avoid unnecessary global state.
- Avoid hardcoded machine-specific paths.

### 9.2 TypeScript and React

When frontend development begins:

- Use TypeScript.
- Keep components focused.
- Separate UI components from data access.
- Validate API responses.
- Avoid hardcoding backend response assumptions.
- Keep shared API types documented.

### 9.3 Configuration

Configuration should be separated from implementation.

Examples include:

- Network interface selection.
- Target addresses.
- Ports.
- Scenario parameters.
- Detection thresholds.
- Storage settings.
- API host and port.

Machine-specific configuration must not be committed if it contains private or sensitive information.

### 9.4 Error Handling

Errors should be handled explicitly.

A failure in one packet or imported record should not automatically terminate the entire processing pipeline.

Error messages should be understandable without exposing secrets or sensitive data.

---

## 10. Testing Contract

Every team is responsible for testing its own implementation.

### 10.1 Unit Tests

Unit tests validate individual functions and components.

Examples:

**Red Team**
- Target validation.
- Scenario configuration.
- Manifest generation.

**Blue Team**
- Packet parsing.
- Event normalization.
- Feature extraction.
- Detection rules.

**Purple Team**
- File validation.
- Event correlation.
- Metric calculations.
- Report generation.

### 10.2 Integration Tests

Integration tests validate communication between components.

Examples:

- Red Team manifest matches the simulation schema.
- Blue Team event matches the network event schema.
- Blue Team alert matches the alert schema.
- Purple Team can import valid manifests, events, and alerts.
- Purple Team rejects malformed data.

### 10.3 End-to-End Tests

End-to-end tests validate a complete scenario.

Example:

1. Red Team executes an authorized TCP simulation.
2. Traffic is captured into a PCAP file.
3. Blue Team processes the PCAP.
4. Blue Team exports events and alerts.
5. Purple Team imports all datasets.
6. Purple Team evaluates the results.
7. The system produces an evaluation report.

### 10.4 Test Data

Tests should use controlled fixtures.

Real sensitive network captures must not be committed to the repository.

Test fixtures should be reproducible and documented.

### 10.5 Test Requirements

A feature should not be considered complete merely because it runs successfully once.

It must also have appropriate tests for expected behavior and relevant failure cases.

---

## 11. Definition of Done

A component is considered complete when:

- [ ] Its responsibility is clearly defined.
- [ ] It follows the architecture.
- [ ] It respects dependency boundaries.
- [ ] Its inputs are validated.
- [ ] Its outputs follow the required contract.
- [ ] Relevant unit tests pass.
- [ ] Relevant integration tests pass.
- [ ] Errors are handled appropriately.
- [ ] Documentation is updated.
- [ ] No sensitive data is committed.
- [ ] Changes are reviewed.
- [ ] It does not break other teams' implementations.

A component is not complete simply because the code has been written.

---

## 12. Development Order and Dependencies

Development should follow the dependencies established by the architecture.

### Phase 1 — Shared Foundations

All teams agree on:

- Architecture.
- Threat model.
- Development contract.
- Communication protocol.
- Shared data schemas.
- Repository conventions.

No team-specific feature implementation should begin until shared contracts are stable enough to support development.

### Phase 2 — Independent Foundations

Each team establishes its package structure, configuration, logging, and test setup.

### Phase 3 — Core Team Components

Red Team implements controlled simulation and manifest generation.

Blue Team implements offline PCAP collection, parsing, normalization, and initial detection.

Purple Team implements import validation and evaluation foundations.

### Phase 4 — Contract Validation

All producers validate their exported data.

All consumers validate their imported data.

Teams test compatibility using shared fixtures.

### Phase 5 — Integration

The three subsystems are tested together using controlled scenarios and offline PCAP files.

### Phase 6 — Live Mode

Live packet capture is introduced after offline processing is reliable.

### Phase 7 — Frontend

The React dashboard is developed after backend interfaces and data formats are sufficiently stable.

---

## 13. Communication and Change Management

All contributors must communicate changes that affect another team.

Examples:

- A new field is added to a simulation manifest.
- A network event changes its timestamp meaning.
- An alert gains a new severity value.
- A detection rule changes its output.
- A component begins requiring a new dependency.
- An API endpoint changes.
- A shared directory is reorganized.

A team should not discover a breaking change only after its implementation stops working.

Important decisions should be recorded in project documentation or an agreed project discussion channel.

### 13.1 Architectural Changes

Changes to fundamental architectural decisions require discussion before implementation.

Examples:

- Switching from file-based exchange to API-based exchange.
- Changing the database.
- Changing the initial protocol scope.
- Changing team responsibilities.
- Allowing Purple Team data into Blue Team detection.
- Changing the deployment arrangement.

---

## 14. Security and Repository Rules

All contributors must follow the security requirements in `docs/threat-model.md`.

Mandatory rules:

1. Do not execute simulations against unauthorized targets.
2. Do not expose development APIs publicly by default.
3. Do not commit credentials or API keys.
4. Do not commit sensitive PCAP files.
5. Do not commit local SQLite databases.
6. Do not commit unnecessary runtime logs.
7. Validate externally supplied data.
8. Keep privileged operations isolated.
9. Review dependency changes.
10. Do not disable security controls merely to make integration easier.

---

## 15. Disagreement Resolution

Technical disagreements should be resolved using the architecture, shared contracts, security requirements, and test evidence.

When teams disagree:

1. Identify the exact design decision.
2. Explain the technical problem.
3. Describe the impact on affected teams.
4. Consider alternatives.
5. Select a solution that preserves system compatibility and security.
6. Update the relevant documentation.
7. Communicate the decision before implementation.

No team should independently introduce a change that breaks another team's contract.

---

## 16. Contract Acceptance Checklist

Before team-specific feature development begins:

- [ ] Each team's responsibilities are understood.
- [ ] Code ownership is clear.
- [ ] Repository structure is agreed upon.
- [ ] Shared data schemas are reviewed.
- [ ] Producer and consumer responsibilities are understood.
- [ ] Dependency restrictions are accepted.
- [ ] Git workflow is agreed upon.
- [ ] Coding standards are understood.
- [ ] Testing requirements are accepted.
- [ ] Definition of Done is understood.
- [ ] Security requirements are accepted.
- [ ] Change management procedures are agreed upon.

---

## 17. Final Development Agreement

CyberSentinel is a collaborative system, not three unrelated applications placed in one repository.

Each team is responsible for its own implementation, but all teams share responsibility for maintaining compatibility, security, and system integrity.

The Red Team generates controlled network activity and exports simulation records.

The Blue Team independently observes network traffic and produces normalized events and evidence-based alerts.

The Purple Team evaluates the relationship between simulation activity, observed events, and detection results.

All teams must follow the shared schemas, documented interfaces, repository conventions, and security requirements.

**The shared architecture and data contracts take priority over individual implementation preferences when compatibility is affected.**

No team should introduce undocumented breaking changes or bypass another team's responsibilities.

This contract establishes the collaboration rules required to develop CyberSentinel as one coherent system.