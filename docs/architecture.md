# CyberSentinel — System Architecture

**Status:** Current implementation
**Contract version:** Shared JSON Schema 1.0
**Scope:** Local educational Purple Team security lab

## 1. Purpose

CyberSentinel integrates three logically separate security functions:

- **Red Team:** generates bounded network activity against explicitly authorized lab targets and records simulation execution.
- **Blue Team:** independently observes network traffic, parses and normalizes it, applies detection rules, and creates evidence-backed alerts.
- **Purple Team:** correlates simulation records with Blue Team observations and alerts, then evaluates the result.

The application is integrated into one repository and local workflow. Logical separation between teams is still required even though the current implementation is not deployed as three independent network services.

CyberSentinel is an educational and portfolio project, not a production IDS/SIEM.

## 2. Architectural principles

1. **Detection independence:** Blue Team detection may use captured traffic, parsed events, reassembled streams, and Blue Team detection configuration. It must not use Red Team manifests, scenario names, expected counts, or simulation outcomes.
2. **Evaluation separation:** Red Team manifests are consumed by Purple Team for correlation and evaluation only.
3. **Schema authority:** `schemas/*.schema.json` define the shared version 1.0 exchange contracts.
4. **Evidence-based alerts:** Alerts reference the observed event IDs supporting the detection.
5. **Authorized testing:** Red Team scenarios must pass target authorization and validation before execution.
6. **Local-first deployment:** The current API is bound to loopback and is not intended for untrusted network access.
7. **Explicit limitations:** A locally successful send does not prove delivery; an observed packet does not prove a complete connection; an alert is not equivalent to one packet.

## 3. Current high-level architecture

```mermaid
flowchart TD
    UI["React + TypeScript dashboard"]
    API["FastAPI on 127.0.0.1"]
    RED["Red Team scenario execution"]
    TARGET["Controlled local demo services"]
    CAP["Blue Team packet capture / PCAP input"]
    PARSE["Protocol parsing and normalization"]
    TCP["Directional TCP stream reassembly"]
    DET["Blue Team detection"]
    DB["SQLite persistence"]
    PURPLE["Purple Team correlation and evaluation"]

    UI <--> API
    API --> RED
    RED --> TARGET
    TARGET --> CAP
    CAP --> PARSE
    PARSE --> TCP
    PARSE --> DET
    TCP --> DET
    PARSE --> DB
    DET --> DB
    RED -->|"simulation record; evaluation only"| PURPLE
    DB --> PURPLE
    PURPLE --> DB
    DB --> API
```

This is a logical view. The exact call graph and storage implementation are defined by the source code.

## 4. Red Team

### Responsibilities

- Load predefined scenario configuration.
- Validate scenario parameters.
- Validate the requested target against explicit authorization.
- Generate bounded TCP, DNS, or HTTP test activity.
- Record attempted operations and local send outcomes.
- Export a schema-conforming simulation record.

### Current scenarios

| ID | Configuration | Protocol | Intent |
|---|---|---|---|
| TS-01 | `tcp_connection_attempts.json` | TCP | Controlled TCP connection attempts |
| TS-02 | `dns_query_burst.json` | DNS | Bounded DNS query burst |
| TS-03 | `http_request_burst.json` | HTTP | Bounded HTTP request burst |
| TS-04 | `tcp_connection_detection_demo.json` | TCP | TCP burst used by integrated detection demo |

Scenario limits and target ports are defined in the configuration files, not inferred from this table. The local lab configuration uses loopback services. `config/authorized_targets.json` is local configuration and must not be committed; the example template is the shareable version.

The target validator restricts targets to configured authorized networks and checks the target identity, protocol, and port. A scenario file alone is not authorization.

### Execution record semantics

The Red Team record describes what the simulator attempted and what its local sending mechanism reported. A successful send count is not a destination-delivery count. The Red Team does not decide whether the activity was observed or detected.

## 5. Blue Team

### Responsibilities

The Blue Team's input is observed network traffic, either from offline PCAP processing or supported packet capture. It does not consume Red Team simulation manifests during detection.

### Current processing responsibilities

The implemented Blue Team package includes:
- packet capture and packet input handling;
- protocol parsing and normalization;
- TCP, UDP, ICMP, DNS, and HTTP observations where supported by the parser;
- DNS-specific metadata extraction;
- HTTP request metadata extraction;
- directional TCP stream reassembly, including handling for out-of-order segments, sequence wraparound, SYN sequence consumption, and conflicting overlaps;
- event creation using the network-event contract;
- detection and alert generation.

The exact supported packet cases are implementation-defined and should be confirmed against tests and source before claiming broader protocol coverage.

### Processing model

```mermaid
flowchart TD
    PCAP["Offline PCAP / captured packets"]
    CAP["Packet input and capture session"]
    PARSER["Protocol parser"]
    DNS["DNS parser"]
    HTTP["HTTP parser"]
    TCP["Directional TCP reassembly"]
    EVENT["Normalized network events"]
    DETECT["Detection rules"]
    ALERT["Evidence-backed alerts"]
    STORE["Event and alert persistence"]

    PCAP --> CAP
    CAP --> PARSER
    PARSER --> DNS
    PARSER --> HTTP
    PARSER --> TCP
    PARSER --> EVENT
    DNS --> EVENT
    HTTP --> EVENT
    TCP --> DETECT
    EVENT --> DETECT
    EVENT --> STORE
    DETECT --> ALERT
    ALERT --> STORE
```

The diagram is conceptual: not every packet follows every protocol-specific path.

### Detection independence

Blue Team detection must be reproducible without Red Team manifests. Red Team scenario labels, expected attempt counts, and simulation IDs must not be used as detection features or rule triggers. Purple Team may use those records only after Blue Team has produced its observations and alerts.

## 6. Purple Team

Purple Team evaluation compares three datasets:

1. **Simulation:** attempted activity and local execution outcomes from Red Team.
2. **Network events:** traffic observations produced by Blue Team.
3. **Alerts:** detection decisions produced by Blue Team and supported by event references.

Purple Team determines correlation status and evaluation outcome. It must preserve uncertainty when the evidence does not establish a reliable relationship.

The shared evaluation contract represents one simulation per evaluation record. Batch analysis, if needed, should be represented as multiple evaluation records or introduced through an agreed future schema revision.

## 7. API and frontend

### Backend

FastAPI provides the local dashboard API. Current routes include:

- `GET /api/health`
- `GET /api/overview`
- `GET /api/simulations`
- `GET /api/events`
- `GET /api/alerts`
- `GET /api/evaluations`
- `POST /api/demos/{demo_type}`
- `GET /api/demos/{job_id}`

The demo endpoint supports the predefined TCP, DNS, and HTTP demonstrations. Demo orchestration uses fixed scenario paths and controlled local services. Demo job state is held in process memory and a single worker is expected; do not run multiple Uvicorn workers for this implementation.

### Frontend

The React/TypeScript dashboard includes:
- Overview
- Red Team
- Blue Team
- Purple Team
- Event Explorer
- Demo Center

The frontend fetches data through the API. It does not currently provide a WebSocket-based live event stream; users may refresh or navigate to retrieve updated results.

## 8. Data persistence and contracts

SQLite is used for application data. Local PCAP files, exports, local authorization configuration, and logs are runtime artifacts and must remain outside version control unless a deliberately sanitized fixture is created.

The authoritative exchange contracts are:

- `schemas/simulation.schema.json`
- `schemas/network_event.schema.json`
- `schemas/alert.schema.json`
- `schemas/evaluation.schema.json`

The contracts are version 1.0. Do not edit them independently. Documentation and code must conform to them. Structural changes require discussion and agreement before updating the schema and all dependent code, docs, and tests.

## 9. Runtime and security boundaries

- Backend bind address: `127.0.0.1`.
- Frontend development server: normally `localhost:5173`.
- Backend API: normally `127.0.0.1:8000`.
- The API currently has no authentication or authorization layer.
- CORS configuration is not authentication.
- Do not expose the API to public or untrusted networks.
- Use only explicitly authorized targets.
- Keep local authorization files, databases, captures, and exports out of Git.
- Do not run the whole application as root merely to enable packet capture; grant only the privileges required by the capture operation.

The current setup is a controlled local lab, not a hardened multi-user deployment.

## 10. Operating modes

### Standalone PCAP analysis

The Blue Team can process an existing PCAP file through `NetworkEventPipeline` and `BlueTeamPipeline`. This supports repeatable analysis and debugging without requiring an active capture interface. Original packet timestamps are preserved as observation timestamps; processing time, when recorded, is separate.

### Integrated demonstration capture

The integrated TCP, DNS, and HTTP demonstrations start `tcpdump` on the Linux loopback interface (`lo`) with a predefined capture filter. The Red Team simulation then generates authorized traffic against a local demo service. After capture stops, the resulting PCAP is validated and passed to the Blue Team pipeline for event processing and detection. Purple Team evaluation follows using the Red Team manifest and Blue Team observations.

This is a capture-then-process workflow, not continuous live packet analysis. It does not establish general-purpose capture support for arbitrary interfaces, remote hosts, or other operating systems.

## 11. Known limitations

- No API authentication or user authorization.
- No general API rate limiting.
- Demo job state is in-memory rather than durable.
- One demo worker is expected.
- No WebSocket live dashboard updates.
- Error responses may expose exception details and are development-oriented.
- Live packet visibility depends on the interface and network topology.
- Detection coverage is limited to implemented rules and parsed evidence.
- The project is not a production IDS, SIEM, or comprehensive security assessment.

## 12. Architecture maintenance

When implementation changes, update this document to describe the actual behavior. Clearly label planned work as planned. Do not describe a proposed component, control, deployment, or workflow as implemented until source code and tests support that claim.
