
"""End-to-end integration tests for the Red Team pipeline."""

import hashlib
import json
import socket
import threading
from pathlib import Path

import pytest

from cybersentinel.red_team.pipeline import RedTeamPipeline


@pytest.fixture
def local_tcp_server():
    """Start a temporary TCP server bound only to localhost."""

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(5)
    server.settimeout(0.2)

    port = server.getsockname()[1]
    stop_event = threading.Event()

    def accept_connections():
        while not stop_event.is_set():
            try:
                connection, _ = server.accept()
                with connection:
                    pass
            except socket.timeout:
                continue
            except OSError:
                break

    thread = threading.Thread(
        target=accept_connections,
        daemon=True,
    )
    thread.start()

    try:
        yield port
    finally:
        stop_event.set()
        thread.join(timeout=1)
        server.close()


def test_complete_red_team_pipeline(
    tmp_path: Path,
    local_tcp_server: int,
):
    """Execute, validate, and export one real local TCP simulation."""

    port = local_tcp_server

    # 1. Create an explicit authorization file.
    authorization_path = tmp_path / "authorization.json"

    authorization = {
        "config_version": "1.0",
        "targets": [
            {
                "target_id": "local-integration-test",
                "description": "Temporary local integration test server",
                "address": "127.0.0.1",
                "allowed_services": [
                    {
                        "protocol": "TCP",
                        "ports": [port],
                    }
                ],
            }
        ],
    }

    authorization_path.write_text(
        json.dumps(authorization, indent=2),
        encoding="utf-8",
    )

    # 2. Create a bounded TCP scenario.
    scenario_path = tmp_path / "scenario.json"

    scenario = {
        "schema_version": "1.0",
        "scenario_id": "TS-99",
        "name": "Local TCP integration test",
        "description": "One authorized TCP connection to localhost.",
        "protocol": "TCP",
        "activity_type": "connection_attempts",
        "target_id": "local-integration-test",
        "target_port": port,
        "execution_limits": {
            "max_attempts": 1,
            "rate_per_second": 1,
            "max_duration_seconds": 5,
        },
    }

    scenario_path.write_text(
        json.dumps(scenario, indent=2),
        encoding="utf-8",
    )

    # 3. Run the real pipeline.
    output_directory = tmp_path / "exports"

    pipeline = RedTeamPipeline()

    result = pipeline.run(
        scenario_path=scenario_path,
        authorization_path=authorization_path,
        output_directory=output_directory,
    )

    # 4. Verify the simulation.
    assert result.scenario.scenario_id == "TS-99"
    assert result.simulation_run.target_ip == "127.0.0.1"
    assert result.simulation_run.target_port == port
    assert result.simulation_run.status == "completed"
    assert result.simulation_run.attempted_count == 1
    assert result.simulation_run.successful_send_count == 1
    assert result.simulation_run.failed_send_count == 0

    # 5. Verify the exported manifest.
    manifest_path = result.export.manifest_path
    checksum_path = result.export.checksum_path

    assert manifest_path.exists()
    assert checksum_path.exists()

    exported_manifest = json.loads(
        manifest_path.read_text(encoding="utf-8")
    )

    assert exported_manifest["scenario_id"] == "TS-99"
    assert exported_manifest["statistics"]["attempted_count"] == 1

    # 6. Independently verify the SHA-256 checksum.
    actual_digest = hashlib.sha256(
        manifest_path.read_bytes()
    ).hexdigest()

    checksum_parts = checksum_path.read_text(
        encoding="utf-8"
    ).split()

    assert checksum_parts == [actual_digest, "simulation.json"]
    assert result.export.sha256 == actual_digest
