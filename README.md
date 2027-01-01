# CyberSentinel

## Collaborative Purple Team Security Lab

CyberSentinel is a local, Python-based Purple Team security lab that connects controlled Red Team traffic generation, independent Blue Team network monitoring and detection, and Purple Team evaluation in one application.

It is an educational and portfolio project. It demonstrates a complete workflow for generating authorized test traffic, observing packets, extracting network metadata, detecting suspicious patterns, producing evidence-backed alerts, and evaluating detection outcomes.

CyberSentinel is designed for controlled lab use. It is not a production intrusion detection system and must not be exposed to untrusted networks.

## What the system does

1. Runs a predefined, authorized network simulation.
2. Captures and parses the resulting network traffic.
3. Normalizes packet observations into versioned network-event records.
4. Applies Blue Team detection logic to observed traffic.
5. Stores events, alerts, simulations, and evaluations.
6. Correlates Red Team simulation records with Blue Team observations and alerts in the Purple Team evaluation stage.
7. Presents the results through a React and TypeScript dashboard.

**Detection independence is a core rule:** Blue Team detection uses observed network traffic and its own detection configuration. It does not consume Red Team manifests, scenario labels, or expected outcomes. Red Team records are used by Purple Team for evaluation and correlation only.

## Architecture

```mermaid
flowchart TD
    UI["React + TypeScript Dashboard"]
    API["FastAPI - localhost"]
    RED["Red Team Simulator"]
    DEMO["Controlled Local Test Services"]
    CAP["Blue Team Packet Capture / PCAP Input"]
    PARSE["Protocol Parsing and TCP Reassembly"]
    DETECT["Blue Team Detection Engine"]
    STORE["SQLite Event Store"]
    PURPLE["Purple Team Correlation and Evaluation"]

    UI <--> API
    API --> RED
    RED --> DEMO
    DEMO --> CAP
    CAP --> PARSE
    PARSE --> DETECT
    PARSE --> STORE
    DETECT --> STORE
    STORE --> PURPLE
    RED -->|"Simulation record for evaluation only"| PURPLE
    PURPLE --> STORE
    STORE --> API
```

The diagram represents the integrated local workflow. Components have distinct responsibilities even though they run within one repository and application.

### Red Team

The Red Team runs predefined scenarios through a scenario manager, authorization/target validation, and traffic simulator. It records what it attempted and the local sending results. A successful local send is not proof that the destination received the traffic.

The configured scenarios are:

| ID | Scenario | Protocol | Purpose |
|---|---|---|---|
| TS-01 | TCP Connection Attempts | TCP | Generate controlled TCP connection attempts |
| TS-02 | DNS Query Burst | DNS | Generate a bounded series of DNS queries |
| TS-03 | HTTP Request Burst | HTTP | Generate a bounded series of HTTP requests |
| TS-04 | TCP Connection Burst Detection Demo | TCP | Generate a larger controlled TCP burst for the integrated demonstration |

Scenario configuration and authorization are separate. A scenario cannot authorize its own target.

### Blue Team

The Blue Team processes observed network traffic. Its current implementation includes packet capture/PCAP processing, protocol parsing, DNS and HTTP parsing, directional TCP stream reassembly, normalized network events, detection, and alert generation.

The Blue Team does not read Red Team manifests to decide whether traffic is suspicious. The same Blue Team pipeline must be able to analyze traffic without knowing which scenario produced it.

The Blue Team supports two PCAP-based workflows:
- Standalone analysis: process an existing PCAP file without requiring an active capture.
- Integrated demonstrations: capture authorized local demo traffic with `tcpdump` on the Linux loopback interface, then process the completed PCAP through the Blue Team pipeline.

The integrated demonstrations perform capture and analysis sequentially; they do not provide continuous live packet analysis.

### Purple Team

The Purple Team evaluates the relationship between:
- Red Team simulation records (attempted activity and execution results);
- Blue Team network events (observed activity); and
- Blue Team alerts (detected behavior).

It reports correlation and detection outcomes while preserving uncertainty. An activity that was not observed is not automatically a detection failure.

## Technology

| Area | Technology |
|---|---|
| Backend and security logic | Python |
| Packet processing | Scapy |
| API | FastAPI |
| Persistence | SQLite |
| Exchange contracts | JSON Schema |
| Frontend | React, TypeScript, Vite |
| Tests | pytest |
| Packet inspection | tcpdump and Wireshark |
| Version control | Git |

## Repository layout

```text
cybersentinel/
├── config/                 # Scenario and authorization configuration templates
├── data/                   # Local runtime data; do not commit captures/databases
├── docs/                   # Project documentation
├── exports/                # Local simulation exports
├── frontend/               # React + TypeScript dashboard
├── schemas/                # Authoritative version 1.0 JSON Schema contracts
├── src/cybersentinel/
│   ├── api/                # FastAPI application and routes
│   ├── blue_team/          # Capture, parsing, reassembly, detection pipeline
│   ├── demo/               # Controlled local demo services and orchestration
│   ├── purple_team/        # Correlation and evaluation
│   ├── red_team/           # Scenario execution and authorization
│   └── shared/             # Shared validation and data utilities
└── tests/                  # Backend unit and integration tests
```

The layout is illustrative; consult the repository for the exact current module inventory.

## Requirements

- Linux environment for the documented local packet-capture workflow.
- Python version satisfying `pyproject.toml`.
- Node.js and npm compatible with the frontend lockfile.
- `tcpdump` installed for packet capture.
- Appropriate packet-capture privileges/capabilities.
- Git.

## Setup

From the repository root:

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

Install frontend dependencies:

```bash
cd frontend
npm ci
cd ..
```

Create a local authorization configuration from the example and review every target and port before running simulations:

```bash
cp config/authorized_targets.example.json config/authorized_targets.json
```

The local authorization file is intentionally excluded from version control. Only authorize systems that you own or have explicit permission to test.

If packet capture requires capabilities on your Linux installation, configure the required privileges deliberately. Do not run the entire application as root merely to make packet capture work.

## Run the application

Start the backend from the repository root:

```bash
source .venv/bin/activate
uvicorn cybersentinel.api.main:app --host 127.0.0.1 --port 8000
```

Start the frontend in a second terminal:

```bash
cd frontend
npm run dev
```

Open the local Vite address shown in the terminal (normally `http://localhost:5173`).

Keep the backend bound to `127.0.0.1`. The API does not currently provide authentication, so it must not be exposed to a public or untrusted network. Keep one Uvicorn worker because demo job state is held in process memory.

## Dashboard

The dashboard currently provides these areas:

- **Overview:** high-level project activity and metrics.
- **Red Team:** simulation records and controlled scenario execution.
- **Blue Team:** observed network events and alerts.
- **Purple Team:** evaluation and correlation results.
- **Event Explorer:** inspection of stored network events.
- **Demo Center:** starts the predefined TCP, DNS, and HTTP end-to-end demonstrations.

The frontend retrieves data through the local API. It does not use a live WebSocket stream; refresh or navigate to retrieve updated data.

## End-to-end demonstrations

The Demo Center runs bounded local demonstrations for TCP, DNS, and HTTP. The integrated workflow coordinates the local test service, Red Team simulator, Blue Team capture and analysis, and Purple Team evaluation.

The demo targets are local lab services (including the configured loopback HTTP and DNS ports). Do not change them to external targets for convenience.

The demo job API is process-local and uses a single worker. Job state is not a durable distributed job queue.

## API

The current API includes these routes:

| Route | Purpose |
|---|---|
| `GET /api/health` | Backend health |
| `GET /api/overview` | Dashboard overview data |
| `GET /api/simulations` | Simulation records |
| `GET /api/events` | Normalized network events |
| `GET /api/alerts` | Security alerts |
| `GET /api/evaluations` | Purple Team evaluations |
| `POST /api/demos/{demo_type}` | Start a supported TCP, DNS, or HTTP demo |
| `GET /api/demos/{job_id}` | Retrieve demo job status/result |

Consult the API source for exact query parameters and response models.

## Data contracts

The JSON Schema files in `schemas/` are the authoritative version 1.0 exchange contracts:

- `simulation.schema.json`
- `network_event.schema.json`
- `alert.schema.json`
- `evaluation.schema.json`

Documentation and application code must follow these schemas. Do not modify a shared schema independently. Any structural change must first be discussed and agreed upon by the affected contributors, then reflected in the schema, documentation, implementation, and tests together.

Important contract conventions include:
- Network endpoints use `ip`.
- DNS metadata uses `dns_query_name`, `dns_query_type`, and `dns_response_code`.
- Alert `evidence` is a nonempty array; each evidence item requires `description` and `event_ids`.
- Each evaluation record refers to one `simulation_id`.
- Shared timestamps are UTC ISO 8601 timestamps ending in `Z`.

## Security boundaries

Implemented controls include:
- Explicit target authorization and target validation for Red Team simulations.
- Predefined, bounded scenarios rather than arbitrary attack commands.
- Fixed local demo targets and services.
- Localhost binding for the API.
- Schema validation and exchange-integrity checks.
- Runtime artifacts such as local authorization files, databases, PCAPs, exports, and logs excluded from Git.

Important limitations:
- The API has no authentication or user authorization.
- CORS restrictions are not authentication.
- General API rate limiting is not implemented.
- The API is intended for localhost use, not public deployment.
- Demo job state is stored in process memory.
- Error responses may expose exception details and should be treated as development-oriented.
- The project is not a comprehensive security product or a substitute for a professional security assessment.

Use only authorized lab targets. Do not run simulations against public systems or networks without explicit authorization.

## Testing

Run backend tests:

```bash
source .venv/bin/activate
pytest
```

Check the frontend:

```bash
cd frontend
npx tsc --noEmit
npm run lint
npm run build
```

Record the actual output and date when presenting test results. Previously recorded results are not a substitute for rerunning the checks against the current checkout.

## Current limitations and future work

The current implementation is a controlled educational lab. Areas that may be improved include:
- broader protocol coverage and more robust protocol edge-case handling;
- additional detection rules and evaluation scenarios;
- persistent demo-job tracking and bounded job retention;
- stronger API authentication/authorization before any multi-user or network deployment;
- improved audit logging and operational monitoring;
- explicit capture-loss and performance reporting;
- additional report export formats;
- live-capture validation on supported interfaces and operating systems.

These are limitations or possible future improvements, not claims of completed functionality.

## Documentation

- [System architecture](docs/architecture.md)
- [Threat model](docs/threat-model.md)
- [Event schema and data model](docs/event-schema.md)
- [Development contract](docs/development-contract.md)
- [Communication protocol](docs/communication-protocol.md)

## Project status

CyberSentinel has an integrated local workflow spanning Red Team simulation, Blue Team network observation and detection, Purple Team evaluation, a FastAPI backend, and a React/TypeScript dashboard. The project is intended for demonstration, learning, and portfolio review in an authorized lab environment.
