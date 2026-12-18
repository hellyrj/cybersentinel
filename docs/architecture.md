# CyberSentinel — System Architecture

**Document:** System Architecture  
**Project:** CyberSentinel — Purple Team Security Lab  
**Status:** Draft for architectural review  
**Version:** 0.1  
**Architecture type:** Distributed, modular, network-based security monitoring and evaluation system

---

## 1. System Overview

### 1.1 Purpose

CyberSentinel is a distributed Purple Team security lab designed to simulate controlled network activity, independently monitor and analyze that activity, detect potentially suspicious behavior, and evaluate the effectiveness of security detections.

The system consists of three cooperating subsystems:

- **Red Team:** Generates controlled network activity based on predefined security scenarios.
- **Blue Team:** Independently monitors network traffic, analyzes observed behavior, and produces security alerts.
- **Purple Team:** Correlates Red Team simulation records with Blue Team observations and alerts to evaluate detection effectiveness.

The system is intended to demonstrate the complete process of network security testing:

1. Generate controlled network activity.
2. Observe network traffic.
3. Extract meaningful information from packets.
4. Identify potentially suspicious patterns.
5. Generate evidence-based alerts.
6. Evaluate whether simulated behavior was successfully detected.
7. Produce reports that help explain detection performance and weaknesses.

CyberSentinel is an educational and experimental security platform. It is not intended to replace a production intrusion detection system.

### 1.2 Main Objectives

The system aims to:

1. Simulate predefined network security scenarios in a controlled environment.
2. Capture and analyze network traffic independently of the simulation process.
3. Parse and normalize relevant network protocols.
4. Extract behavioral features from observed network events.
5. Detect suspicious network patterns using configurable detection rules.
6. Generate structured alerts supported by observable evidence.
7. Correlate simulation records with observed events and alerts.
8. Evaluate detection effectiveness using measurable metrics.
9. Produce investigation results and reports.
10. Support both offline PCAP analysis and, eventually, live network monitoring.

### 1.3 Initial Scope

The initial implementation focuses on three network protocols:

| Protocol | Initial focus | Example behaviors |
|---|---|---|
| TCP | Connection behavior | Repeated connection attempts, unusual connection patterns, port-scan-like activity |
| DNS | Domain resolution behavior | Unusual query frequency, suspicious query patterns, unusual domain characteristics |
| HTTP | Request behavior | Unusual methods, repeated requests, suspicious request patterns |

The system will primarily analyze network metadata and observable protocol behavior.

Encrypted traffic will not be assumed to be readable. For example, HTTPS payload contents cannot normally be inspected without additional decryption capabilities and appropriate authorization. Initial detection should therefore rely on information that is actually observable.

### 1.4 Out of Scope

The initial version will not implement:

- Malware development or deployment.
- Credential theft or password harvesting.
- Unauthorized exploitation of public systems.
- Persistence mechanisms.
- Endpoint monitoring or host-based detection.
- Unrestricted public IP scanning.
- Arbitrary attack execution.
- General-purpose vulnerability exploitation.
- Automatic decryption of encrypted network traffic.

These areas are outside the initial project scope.

---

## 2. System Architecture

### 2.1 High-Level Architecture

CyberSentinel follows a modular, three-team architecture.

Each team has a distinct responsibility and produces structured output that can be consumed by another subsystem.

```mermaid
flowchart TD
    R[RED TEAM - Ubuntu]
    B[BLUE TEAM - Windows]
    P[PURPLE TEAM - Evaluation]
    S[Shared Schemas and Contracts]
    U[Users / Reports]

    R -->|Controlled network traffic| B
    R -->|Simulation manifests| P
    B -->|Normalized network events| P
    B -->|Security alerts| P
    P -->|Evaluation results and reports| U

    S -.-> R
    S -.-> B
    S -.-> P
```

The Red and Blue Teams operate independently. The Purple Team evaluates their outputs without interfering with Blue Team detection.

### 2.2 Architectural Principles

The system follows these principles:

**Separation of responsibilities**

Each team performs a clearly defined function. Red generates activity, Blue observes and detects, and Purple evaluates.

**Independent detection**

Blue Team detection must depend only on observed network evidence and detection configuration. It must not depend on Red Team scenario labels, manifests, or expected outcomes.

**Modular design**

Each subsystem is divided into components with specific responsibilities. Components should communicate through defined interfaces rather than depending directly on another team's internal implementation.

**Shared contracts**

All exchanged data must follow documented schemas and validation rules.

**Operating-system independence**

Core parsing, normalization, feature extraction, and detection logic should not depend on a particular operating system. Platform-specific operations, especially packet capture, should be isolated.

**Evidence-based detection**

Every alert should contain enough information to explain why the detection engine generated it.

**Controlled testing**

All simulations must operate against explicitly authorized targets in a controlled environment.

**Extensibility**

The architecture should allow additional protocols, scenarios, detection rules, and evaluation metrics to be added without redesigning the entire system.

---

## 3. Red Team Architecture

### 3.1 Responsibility

The Red Team generates controlled network activity representing predefined security scenarios.

Its responsibility is to produce test traffic and accurately document what it attempted to generate.

The Red Team does not determine whether its activity was successfully detected. That responsibility belongs to the Blue and Purple Teams.

### 3.2 Internal Components

#### 3.2.1 Scenario Manager

Responsible for:

- Defining available simulation scenarios.
- Loading scenario configurations.
- Managing scenario parameters.
- Assigning unique simulation and scenario identifiers.
- Controlling simulation execution.

A scenario describes the intended network behavior, target, protocol, and execution parameters.

#### 3.2.2 Target Validator

Responsible for:

- Validating target addresses.
- Checking whether targets are explicitly authorized.
- Rejecting targets outside the configured testing environment.
- Validating ports and protocol parameters.
- Preventing accidental execution against unauthorized systems.

The simulator must not execute a scenario until target validation succeeds.

#### 3.2.3 Traffic Simulator

Responsible for:

- Generating controlled TCP traffic.
- Generating controlled DNS queries.
- Generating controlled HTTP requests.
- Executing predefined scenarios.
- Recording execution results.

The simulator must distinguish between an attempted transmission and a successfully completed network operation.

For example, successfully sending a packet from Ubuntu does not prove that the destination received it.

#### 3.2.4 Simulation Logger

Responsible for recording:

- Simulation identifiers.
- Scenario identifiers.
- Execution timestamps.
- Target information.
- Protocol information.
- Attempted actions.
- Execution results.
- Errors and failures.

The logger records what happened inside the Red Team subsystem. It does not claim that the Blue Team observed the activity.

#### 3.2.5 Manifest Exporter

Responsible for:

- Collecting simulation execution records.
- Validating manifest data.
- Exporting structured JSON files.
- Providing simulation records for Purple Team evaluation.

### 3.3 Red Team Internal Flow

```mermaid
flowchart TD
    A[Scenario Manager]
    B[Target Validator]
    C[Traffic Simulator]
    D[Simulation Logger]
    E[Manifest Exporter]

    A --> B
    B -->|Valid target| C
    B -->|Invalid target| X[Reject Scenario]
    C --> D
    D --> E

    C -->|Network traffic| N[Authorized Test Network]
```

### 3.4 Red Team Output

The Red Team produces two outputs:

1. **Network traffic:** The actual traffic generated by the simulator.
2. **Simulation manifest:** A structured record describing the intended scenario and its execution.

A simulation manifest should contain information such as:

- `simulation_id`
- `scenario_id`
- `scenario_type`
- `protocol`
- `source`
- `destination`
- `start_time`
- `end_time`
- `attempted_actions`
- `execution_results`
- `status`

The exact schema and required fields will be defined in the shared data contracts.

---

## 4. Blue Team Architecture

### 4.1 Responsibility

The Blue Team independently monitors network traffic, analyzes observed behavior, identifies suspicious patterns, and generates security alerts.

It must operate without access to Red Team simulation manifests during detection.

This separation is essential. If the Blue Team knows what the Red Team intends to simulate, it could generate expected alerts instead of genuinely detecting suspicious behavior.

### 4.2 Internal Components

#### 4.2.1 Network Collector

Responsible for receiving network traffic from two possible sources:

- Offline PCAP files.
- Live network interfaces.

The collector provides packets to the processing pipeline.

Live capture is platform-dependent and may require elevated privileges and additional drivers.

On Windows, live packet capture will generally require Npcap and appropriate permissions.

On Ubuntu, packet capture may require root privileges or suitable packet-capture capabilities.

These operating-system-specific requirements must be isolated from the core processing logic.

#### 4.2.2 Protocol Parser

Responsible for extracting information from captured packets.

Initial protocol support:

- TCP
- DNS
- HTTP

For example, a TCP packet may contain:

- Source IP address.
- Destination IP address.
- Source port.
- Destination port.
- TCP flags.
- Packet length.
- Timestamp.

The parser extracts relevant information and passes it to the normalization stage.

#### 4.2.3 Event Normalizer

Responsible for converting parsed packet information into a consistent internal event format.

Different protocols contain different fields. Normalization provides a common structure so that downstream components do not need to understand every protocol-specific representation.

Protocol-specific fields can still be retained where necessary.

#### 4.2.4 Connection Tracker

Responsible for correlating related packets and maintaining connection-related state.

For example, it can identify related TCP packets and track connection behavior.

It should distinguish between:

- An individual packet.
- A sequence of packets.
- A connection attempt.
- An established connection.

These are different concepts and must not be treated as interchangeable.

#### 4.2.5 Feature Extractor

Responsible for extracting behavioral information from normalized events and connection records.

Examples include:

- Number of connection attempts.
- Number of distinct destination ports.
- Frequency of DNS queries.
- Number of HTTP requests.
- Request patterns over a defined time window.

Features provide the information required by the detection engine.

#### 4.2.6 Detection Engine

Responsible for evaluating observed network behavior against predefined detection rules.

Examples:

- Repeated connection attempts to multiple ports.
- Unusual DNS query frequency.
- Suspicious HTTP request patterns.

The detection engine should produce structured detection results containing:

- Detection rule identifier.
- Severity.
- Related event identifiers.
- Detection timestamp.
- Evidence.
- Explanation.

The initial implementation will prioritize understandable, rule-based detection.

More advanced statistical or machine-learning approaches may be considered later.

#### 4.2.7 Alert Manager

Responsible for:

- Receiving detection results.
- Creating structured alerts.
- Assigning alert identifiers.
- Managing alert severity.
- Recording alert timestamps.
- Associating alerts with supporting events.

An alert represents a detection decision, not simply an individual packet.

#### 4.2.8 Event Store

Responsible for storing normalized network events, detection results, and alerts.

SQLite will be used initially.

The proposed approach is to store normalized network metadata and alerts rather than retaining every raw packet indefinitely.

Storage limits and retention policies will be defined to prevent unnecessary data accumulation.

#### 4.2.9 API and Export Service

The API provides access to Blue Team outputs.

FastAPI will be used for the initial backend API.

The export service provides structured files for Purple Team evaluation.

The API and export service should expose stable data formats rather than internal implementation details.

### 4.3 Blue Team Internal Flow

```mermaid
flowchart TD
    A[PCAP Input]
    B[Live Capture]
    C[Network Collector]
    D[Protocol Parser]
    E[Event Normalizer]
    F[Connection Tracker]
    G[Feature Extractor]
    H[Detection Engine]
    I[Alert Manager]
    J[Event Store]
    K[API and Export Service]

    A --> C
    B --> C
    C --> D
    D --> E
    E --> F
    F --> G
    E --> G
    G --> H
    H --> I
    E --> J
    I --> J
    J --> K
```

The processing flow is logically sequential, but some components may operate independently or in parallel as the implementation develops.

For example, normalized events may be stored even when they do not trigger an alert.

### 4.4 Blue Team Outputs

The Blue Team produces two primary datasets:

**Normalized network events**

These describe observed network behavior.

Example fields:

- `event_id`
- `timestamp`
- `protocol`
- `source_ip`
- `source_port`
- `destination_ip`
- `destination_port`
- `event_type`
- `protocol_metadata`

**Security alerts**

These describe suspicious behavior identified by the detection engine.

Example fields:

- `alert_id`
- `timestamp`
- `rule_id`
- `severity`
- `description`
- `related_event_ids`
- `evidence`

The final fields and validation requirements will be defined in the shared schemas.

---

## 5. Purple Team Architecture

### 5.1 Responsibility

The Purple Team evaluates how effectively the Blue Team detects the activity generated by the Red Team.

It compares three different perspectives:

1. What the Red Team intended and attempted to generate.
2. What the Blue Team actually observed.
3. What the Blue Team identified as suspicious and reported through alerts.

The Purple Team is responsible for determining whether the defensive system successfully identified the simulated behavior.

It must not influence the Blue Team's detection decisions.

### 5.2 Internal Components

#### 5.2.1 Simulation Importer

Responsible for importing and validating Red Team simulation manifests.

#### 5.2.2 Event Importer

Responsible for importing and validating normalized network events exported by the Blue Team.

#### 5.2.3 Alert Importer

Responsible for importing and validating Blue Team security alerts.

#### 5.2.4 Event Correlator

Responsible for identifying relationships between:

- Simulation records.
- Observed network events.
- Generated security alerts.

Correlation should use available identifiers, timestamps, protocol information, and network metadata.

It must not assume that matching timestamps alone prove that two records describe the same activity.

#### 5.2.5 Detection Evaluator

Responsible for evaluating whether simulated behavior was detected.

It should distinguish between:

- Activity successfully generated.
- Activity observed by the Blue Team.
- Activity detected by the Blue Team.
- Activity that was not observed.
- Activity that was observed but not detected.

#### 5.2.6 Metrics Calculator

Responsible for calculating evaluation metrics.

Potential metrics include:

| Metric | Meaning |
|---|---|
| Observation coverage | Proportion of successfully generated activity represented in Blue Team observations |
| Detection coverage | Proportion of eligible simulated activity successfully detected |
| Detection latency | Time between relevant observed activity and the corresponding alert |
| False-positive count | Alerts that do not correspond to relevant suspicious activity in the evaluation dataset |
| Missed detection count | Eligible simulated activity that was observed but did not produce the expected detection |
| Evidence quality | Whether alerts contain sufficient supporting event information |

Metric definitions must be documented carefully.

For example, an activity that was never observed should not automatically be classified as a detection failure. It may indicate a capture or visibility problem.

Similarly, one alert may represent several related packets. Detection metrics should therefore be calculated using defined scenario-level or event-level units rather than assuming one packet equals one alert.

#### 5.2.7 Investigation Analyzer

Responsible for examining evaluation results and identifying weaknesses.

Examples:

- Why was a scenario not detected?
- Was the activity missing from the capture?
- Did the parser fail to extract relevant information?
- Did the detection rule fail to recognize the behavior?
- Did the alert lack sufficient evidence?

#### 5.2.8 Report Generator

Responsible for producing structured evaluation reports.

Reports should summarize:

- Simulation results.
- Observed activity.
- Generated alerts.
- Detection performance.
- Missed detections.
- Potential false positives.
- Detection latency.
- Investigation findings.

### 5.3 Purple Team Internal Flow

```mermaid
flowchart TD
    A[Simulation Manifest Importer]
    B[Network Event Importer]
    C[Alert Importer]
    D[Event Correlator]
    E[Detection Evaluator]
    F[Metrics Calculator]
    G[Investigation Analyzer]
    H[Report Generator]

    A --> D
    B --> D
    C --> D
    D --> E
    E --> F
    F --> G
    G --> H
```

### 5.4 Deployment Decision

**Proposed decision:** The Purple Team will initially be a separately runnable module within the same Python project rather than a completely independent application.

This means:

- It has its own package and responsibilities.
- It can be executed independently.
- It imports data through defined interfaces.
- It does not directly depend on Red or Blue internal implementation details.
- It can later be separated into an independent service if the project requires it.

This approach avoids unnecessary deployment complexity while preserving architectural separation.

---

## 6. System Data Flow

### 6.1 Complete Data Flow

The system follows this overall process:

```mermaid
flowchart TD
    R[Red Team Simulation]
    T[Generated Network Traffic]
    M[Simulation Manifest]

    C[Blue Team Collector]
    P[Protocol Parsing and Normalization]
    F[Feature Extraction]
    D[Detection Engine]
    E[Normalized Network Events]
    A[Security Alerts]

    I[Purple Team Import]
    X[Correlation and Evaluation]
    O[Evaluation Reports]

    R --> T
    R --> M
    T --> C
    C --> P
    P --> F
    P --> E
    F --> D
    D --> A

    M --> I
    E --> I
    A --> I
    I --> X
    X --> O
```

### 6.2 Red Team Data Flow

1. A user selects a predefined scenario.
2. The Scenario Manager loads its configuration.
3. The Target Validator checks whether the destination is authorized.
4. The Traffic Simulator generates the requested network activity.
5. The Simulation Logger records execution details.
6. The Manifest Exporter produces a JSON manifest.

The simulator must record what it attempted, not claim that all generated traffic reached its destination.

### 6.3 Blue Team Data Flow

1. The Network Collector receives packets from a PCAP file or live interface.
2. The Protocol Parser extracts relevant protocol information.
3. The Event Normalizer converts the extracted information into a common format.
4. The Connection Tracker correlates related packets where necessary.
5. The Feature Extractor calculates behavioral features.
6. The Detection Engine evaluates the features against configured rules.
7. The Alert Manager creates alerts when suspicious behavior is identified.
8. Events and alerts are stored in SQLite.
9. The Export Service makes the results available to Purple Team evaluation.

### 6.4 Purple Team Data Flow

1. The Purple Team imports simulation manifests.
2. It imports normalized network events.
3. It imports security alerts.
4. The Event Correlator identifies relationships between the datasets.
5. The Detection Evaluator assesses detection outcomes.
6. The Metrics Calculator calculates performance metrics.
7. The Investigation Analyzer identifies possible weaknesses.
8. The Report Generator produces evaluation results.

### 6.5 Example Scenario

Consider a controlled TCP scenario that generates connection attempts toward multiple ports on an authorized test machine.

The Red Team records:

- The simulation identifier.
- The intended destination.
- The attempted connection activity.
- The execution timestamps.
- The number of attempted operations.

The Blue Team independently captures packets and identifies:

- Source and destination addresses.
- TCP flags.
- Destination ports.
- Packet timestamps.
- Related connection behavior.

The Feature Extractor may calculate the number of distinct destination ports contacted within a defined time window.

The Detection Engine evaluates this behavior against a configured rule.

If the behavior meets the rule's conditions, the Alert Manager creates an alert containing supporting event identifiers.

The Purple Team then compares the Red and Blue datasets.

For example:

- Red attempted 20 connection operations.
- Blue observed evidence corresponding to 18 operations.
- Blue generated one alert covering the suspicious pattern.

This does not automatically mean the detection rate is 100%, 90%, or 5%.

The Purple Team must first establish the evaluation unit and determine whether the alert correctly represents the relevant scenario.

This distinction is important because:

**A packet is not necessarily a connection, a connection is not necessarily a scenario, and an alert is not necessarily equivalent to one packet.**

---

## 7. Communication Architecture

### 7.1 Initial Communication Method

**Proposed decision:** The initial implementation will use file-based communication between teams.

The Red and Blue Teams will export structured JSON files. The Purple Team will import these files for evaluation.

This avoids requiring all three subsystems to run simultaneously or communicate through a network API.

It also allows the Red and Blue Teams to be developed and tested independently.

### 7.2 Data Exchange

| Producer | Consumer | Data | Format |
|---|---|---|---|
| Red Team | Purple Team | Simulation manifests | JSON |
| Blue Team | Purple Team | Normalized network events | JSON |
| Blue Team | Purple Team | Security alerts | JSON |
| Purple Team | User | Evaluation reports | JSON initially |

PCAP files may also be transferred to the Blue Team as input for offline analysis.

### 7.3 Future Communication

An API-based exchange may be introduced later.

For example:

- Red Team could submit simulation manifests through an API.
- Blue Team could expose events and alerts through FastAPI.
- Purple Team could retrieve evaluation data automatically.

However, this is a future extension and is not required for the initial implementation.

### 7.4 Shared Data Contracts

All exchanged data must follow documented schemas.

The repository will contain JSON Schema definitions for:

- `simulation.schema.json`
- `network_event.schema.json`
- `alert.schema.json`
- `evaluation.schema.json`

Python components should validate incoming and outgoing data.

Pydantic may be used for application-level validation, while JSON Schema provides language-independent contracts.

The shared schemas define what information is exchanged. They do not dictate how each team implements its internal logic.

### 7.5 Identifiers

The system should use stable identifiers to support correlation.

Initial identifiers include:

- `simulation_id`
- `scenario_id`
- `event_id`
- `alert_id`
- `rule_id`

Identifiers must be unique within their defined scope.

The relationship between a simulation, multiple observed events, and multiple alerts must be documented rather than assumed to be one-to-one.

---

## 8. Deployment Architecture

### 8.1 Initial Deployment Environment

The initial deployment uses two computers with different operating systems.

| Machine | Operating system | Responsibility |
|---|---|---|
| Machine 1 | Ubuntu Linux | Red Team |
| Machine 2 | Windows | Blue Team |

The Purple Team evaluation module can initially run on either machine because it works with exported files.

The exact frontend deployment location remains open for a later decision.

### 8.2 Ubuntu Deployment — Red Team

The Ubuntu machine will contain:

- Python virtual environment.
- Red Team simulation package.
- Scenario configurations.
- Target validation logic.
- Traffic generation components.
- Simulation logging.
- Manifest export functionality.

The Red Team will communicate with authorized test targets through the configured network environment.

### 8.3 Windows Deployment — Blue Team

The Windows machine will contain:

- Python environment.
- Network capture dependencies.
- Npcap for live capture where required.
- Blue Team processing package.
- Protocol parsers.
- Connection tracking.
- Feature extraction.
- Detection engine.
- SQLite database.
- FastAPI service.
- Event and alert export functionality.

Core processing and detection logic should remain independent of Windows-specific capture dependencies.

### 8.4 Purple Team Deployment

The Purple Team will initially be part of the same Python project but independently executable.

It will consume exported files rather than requiring direct access to another team's internal modules.

### 8.5 GitHub Repository

The project will use a single GitHub monorepository.

The repository will contain:

- Source code for all three teams.
- Shared schemas.
- Architecture and design documentation.
- Threat model.
- Communication contracts.
- Tests.
- Configuration templates.
- Development instructions.

GitHub is used for source-code collaboration and version control.

It is not used to transfer live packet traffic or store sensitive captures.

Raw PCAP files, credentials, local databases, and other sensitive runtime data must not be committed to the repository.

---

## 9. Operating Modes

CyberSentinel will support two operating modes.

### 9.1 Offline Mode — Initial Priority

Offline mode uses previously captured PCAP files.

This is the recommended starting point because it allows the Blue Team to be developed and tested without depending on live network visibility.

#### Workflow

1. Red Team generates controlled network activity in an authorized test environment.
2. Network traffic is captured into a PCAP file.
3. The PCAP file is transferred to the Windows machine.
4. The Blue Team loads the PCAP file.
5. The Network Collector processes packets.
6. The processing pipeline generates normalized events and alerts.
7. The Blue Team exports the results.
8. The Purple Team imports the simulation manifest, events, and alerts.
9. The Purple Team evaluates the results.

#### Advantages

- No requirement for continuous communication between computers.
- Easier debugging and repeatable tests.
- The same PCAP can be analyzed multiple times.
- Easier development without live capture privileges.
- Suitable for automated testing.

#### Limitations

- No immediate monitoring.
- Detection latency may be measured only within the offline processing context unless capture timestamps and processing timestamps are separately recorded.
- PCAP transfer is manual initially.

### 9.2 Live Mode — Future Extension

Live mode allows the Blue Team to monitor traffic while the Red Team generates activity.

#### Workflow

1. Red Team starts a controlled simulation.
2. The simulator generates network traffic.
3. Blue Team captures traffic from its selected network interface.
4. Packets are processed continuously.
5. Events and alerts are stored.
6. Results are exported or retrieved by Purple Team.
7. Purple Team evaluates the simulation.

#### Requirements and Challenges

Live mode introduces additional technical requirements:

- Correct network interface selection.
- Packet capture permissions.
- Npcap on Windows where required.
- Firewall configuration.
- Network connectivity between machines.
- Appropriate network topology.
- Clock synchronization.
- Packet loss monitoring.
- Capture buffer management.
- Potential network isolation or client-to-client restrictions.

An important limitation is that a normal switched Wi-Fi network does not necessarily expose one computer's traffic to another computer.

The Windows machine can only capture traffic visible to its network interface. Merely connecting both machines to the same Wi-Fi network does not guarantee that Windows will see all traffic generated by Ubuntu.

Therefore, live capture visibility must be tested before assuming that the Blue Team can observe Red Team traffic.

Offline PCAP mode remains the fallback if live visibility cannot be established.

---

## 10. Technology Stack

The initial technology choices are:

| Area | Technology | Purpose |
|---|---|---|
| Programming language | Python | Security logic and backend |
| Packet manipulation and analysis | Scapy | Controlled packet generation and packet processing |
| Backend API | FastAPI | Exposing Blue Team data |
| Database | SQLite | Initial event and alert storage |
| Data validation | Pydantic and JSON Schema | Validating shared data |
| Frontend | React + TypeScript | Future monitoring and evaluation dashboard |
| Testing | Pytest | Unit and integration testing |
| Packet inspection | Wireshark | Manual network analysis and debugging |
| Version control | Git and GitHub | Collaboration and source management |
| Communication | JSON | Structured data exchange |

Technology choices may be revised if technical constraints arise, but changes must preserve the shared architectural contracts.

---

## 11. Data Storage Architecture

### 11.1 Initial Database

SQLite will be used by the Blue Team.

It is suitable for the initial implementation because it is lightweight and does not require a separate database server.

### 11.2 Data Categories

The Blue Team may store:

- Normalized network events.
- Detection results.
- Security alerts.
- Detection rule metadata.
- Processing metadata.

Raw PCAP files will be treated as separate input artifacts rather than automatically stored indefinitely inside SQLite.

### 11.3 Proposed Storage Policy

The proposed approach is to store normalized network metadata and alerts, with configurable retention limits.

The system should avoid collecting or retaining unnecessary sensitive information.

Raw packet payloads should not be stored by default unless explicitly needed for an authorized test.

Database cleanup and retention behavior must be documented.

---

## 12. Time and Synchronization

Timestamps are essential for correlation between the Red and Blue Teams.

The system should use UTC timestamps in exchanged data.

Recommended timestamp format:

`2026-12-18T10:30:00.000Z`

The system should distinguish between:

- Simulation start time.
- Simulation end time.
- Packet capture timestamp.
- Event processing timestamp.
- Alert generation timestamp.
- File export timestamp.

These timestamps represent different events and should not be treated as interchangeable.

### Proposed Decision

For live experiments, the two machines should have synchronized system clocks.

Clock synchronization is particularly important when calculating detection latency and correlating events across machines.

For offline analysis, original packet timestamps should be preserved rather than replaced with the time at which a PCAP is processed.

---

## 13. Security Boundaries and Constraints

CyberSentinel is a security testing platform, so the system itself must follow security boundaries.

### 13.1 Authorized Targets

The Red Team must only generate traffic toward explicitly configured and authorized targets.

The Target Validator must reject unauthorized destinations.

### 13.2 Independent Blue Team

The Blue Team must not receive Red Team manifests or scenario labels during detection.

Only the Purple Team receives the information required to evaluate detection performance.

### 13.3 Local API Access

The initial FastAPI service and future dashboard should remain local or restricted to the authorized lab network.

They must not be exposed publicly by default.

### 13.4 Sensitive Data

The system should minimize collection and storage of sensitive information.

- Do not store credentials.
- Avoid unnecessary payload retention.
- Do not commit sensitive PCAP files.
- Do not commit API keys or passwords.
- Keep local runtime data out of version control.

### 13.5 Privileges

Packet capture and packet generation may require elevated privileges.

The project should avoid running the entire application with administrative privileges when only a specific operation requires them.

### 13.6 Input Validation

All imported manifests, events, alerts, scenario configurations, and API inputs must be validated.

Invalid or malformed input should be rejected safely.

---

## 14. Architectural Boundaries and Design Decisions

The following table summarizes the current proposed architecture.

| Area | Proposed decision |
|---|---|
| Overall architecture | Three cooperating subsystems |
| Red Team platform | Ubuntu |
| Blue Team platform | Windows |
| Purple Team | Independently runnable module in the same project |
| Repository | Single GitHub monorepo |
| Backend language | Python |
| Frontend | React + TypeScript |
| Initial protocols | TCP, DNS, HTTP |
| Traffic generation | Scapy |
| Packet processing | Scapy-based processing pipeline |
| Blue Team API | FastAPI |
| Initial database | SQLite |
| Shared data format | JSON |
| Schema validation | JSON Schema and Pydantic |
| Initial communication | File-based exchange |
| Future communication | API-based exchange |
| Initial analysis mode | Offline PCAP |
| Future analysis mode | Live packet capture |
| Detection approach | Evidence-based, rule-based detection initially |
| Time format | UTC |
| Storage | Normalized metadata and alerts with retention limits |
| Detection independence | Blue Team cannot use Red Team manifests |
| Security scope | Authorized, controlled network testing |

### 14.1 Dependency Boundaries

The architecture establishes the following dependency rules:

**Red Team**

- May depend on shared schemas and shared utilities.
- Must not depend on Blue Team internal modules.
- Must not depend on Purple Team evaluation logic.

**Blue Team**

- May depend on shared schemas and shared utilities.
- Must not depend on Red Team simulation logic or manifests.
- Must not depend on Purple Team evaluation logic.

**Purple Team**

- May depend on shared schemas and its own evaluation components.
- May import exported data from Red and Blue.
- Must not modify Red or Blue execution results.
- Must not influence Blue Team detection decisions.

**Shared components**

- Define data contracts.
- Provide common validation rules where appropriate.
- Avoid implementing team-specific detection or simulation behavior.

### 14.2 Architectural Evolution

The initial architecture prioritizes independent development and reliable data exchange.

Future improvements may include:

- Automated API-based data exchange.
- A real-time monitoring dashboard.
- Additional network protocols.
- More advanced detection algorithms.
- Improved event correlation.
- More detailed evaluation metrics.
- Separate deployment of the Purple Team.
- Additional database capabilities if SQLite becomes insufficient.

These are future extensions, not requirements for the initial implementation.

---

## 15. Quality Attributes

The architecture should satisfy the following quality requirements.

### 15.1 Modularity

Each team and component should have a clearly defined responsibility.

Changes to one component should not require unnecessary changes to unrelated components.

### 15.2 Interoperability

The Ubuntu and Windows implementations must exchange data using documented, platform-independent formats.

### 15.3 Reliability

The system should handle malformed input, missing files, capture failures, and processing errors without silently producing misleading results.

### 15.4 Testability

Each subsystem should support independent unit and integration testing.

Offline PCAP files and controlled test fixtures should make Blue Team behavior reproducible.

### 15.5 Explainability

Detection rules should produce understandable results with supporting evidence.

Purple Team evaluation should explain how metrics were calculated.

### 15.6 Maintainability

Components should be small enough to understand, test, and modify independently.

Shared contracts should be documented and version-controlled.

### 15.7 Portability

Core processing and evaluation logic should be portable across operating systems.

Only platform-dependent functionality should require operating-system-specific implementation.

---

## 16. Initial Development Strategy

Implementation should follow the architectural dependencies rather than starting all components simultaneously.

### Phase 1 — Architecture and Contracts

- Finalize the architecture document.
- Finalize the threat model.
- Define team responsibilities.
- Define communication contracts.
- Review and finalize JSON schemas.
- Establish repository conventions.

### Phase 2 — Independent Team Foundations

- Establish Red Team package structure.
- Establish Blue Team package structure.
- Establish Purple Team package structure.
- Implement shared validation and configuration foundations.
- Create basic tests.

### Phase 3 — Offline Processing

- Implement controlled Red Team scenarios.
- Generate test network traffic.
- Capture traffic into PCAP files.
- Implement Blue Team PCAP processing.
- Parse and normalize TCP, DNS, and HTTP.
- Store normalized events.
- Implement initial detection rules.
- Generate alerts.

### Phase 4 — Purple Team Evaluation

- Import manifests, events, and alerts.
- Implement correlation.
- Define evaluation units and metrics.
- Evaluate detection results.
- Generate reports.

### Phase 5 — Integration and Testing

- Integrate the three subsystems.
- Test complete scenarios.
- Investigate missed detections.
- Validate data exchange across Ubuntu and Windows.
- Test malformed inputs and failure cases.

### Phase 6 — Live Capture

- Configure the lab network.
- Validate packet visibility.
- Configure Windows capture dependencies.
- Test live traffic collection.
- Compare live results with offline PCAP results.

### Phase 7 — Dashboard

- Implement the React + TypeScript frontend.
- Display network events.
- Display security alerts.
- Display Purple Team evaluation results.
- Add filtering and investigation capabilities.

---

## 17. Initial Architecture Acceptance Criteria

Before implementation begins, the architecture should establish agreement on the following:

1. Red, Blue, and Purple have clearly separated responsibilities.
2. Blue Team detection is independent of Red Team simulation knowledge.
3. All team-to-team communication uses documented data contracts.
4. The Ubuntu and Windows deployment responsibilities are clear.
5. Offline PCAP analysis is the initial operating mode.
6. Live capture is treated as a future extension.
7. The Purple Team can run independently without requiring a separate application initially.
8. The initial database and storage approach are agreed upon.
9. Timestamp and correlation requirements are documented.
10. Security boundaries and authorized testing requirements are clear.
11. All teams understand what data they must produce and consume.
12. No team begins implementing features that depend on unresolved shared contracts.

---

## 18. Open Architectural Decisions

The following decisions require explicit review before this document is considered final.

### Decision 1 — Purple Team Deployment

**Proposal:** Keep Purple Team inside the same Python project as an independently runnable module.

**Reason:** This preserves separation without introducing unnecessary deployment complexity.

**Alternative:** Deploy Purple Team as a completely independent application or service.

### Decision 2 — Blue Team Event Storage

**Proposal:** Store normalized network metadata and alerts in SQLite, with configurable retention limits.

**Reason:** This provides useful historical data for investigation and evaluation without requiring indefinite raw packet storage.

**Alternative:** Store only selected events and alerts to reduce storage requirements.

### Decision 3 — Timestamp Synchronization

**Proposal:** Use UTC timestamps everywhere and synchronize system clocks for live experiments.

**Reason:** Accurate timestamps are necessary for meaningful correlation and detection latency calculations.

**Alternative:** Preserve timestamps independently and account for clock differences during evaluation.

### Decision 4 — Frontend Deployment

**Proposal:** Decide the frontend deployment location after the backend APIs and data exchange are stable.

**Reason:** The frontend should not introduce unnecessary dependencies between the two operating systems during initial development.

### Decision 5 — Network Arrangement

**Proposal:** Begin with offline PCAP exchange and validate live network visibility before committing to a live deployment arrangement.

**Reason:** Sharing the same Wi-Fi network does not guarantee that one machine can capture another machine's traffic.

---

## 19. Final Architectural Statement

CyberSentinel is designed as a modular, distributed Purple Team security lab in which network activity generation, independent detection, and defensive evaluation are separated into three cooperating subsystems.

The Red Team produces controlled network activity and simulation records. The Blue Team independently observes network traffic and generates evidence-based security alerts. The Purple Team correlates the resulting datasets and evaluates detection effectiveness.

The initial implementation prioritizes a shared monorepository, Python-based security logic, platform-independent JSON contracts, offline PCAP processing, SQLite storage, and independent team responsibilities.

The architecture is intended to support collaboration across Ubuntu and Windows while allowing each team to develop, test, and evolve its internal components without breaking the system's shared interfaces.

**No team-specific feature implementation should begin until the architecture, threat model, and shared communication contracts have been reviewed and agreed upon.**