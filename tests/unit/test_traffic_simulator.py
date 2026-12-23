
import errno
from pathlib import Path
from unittest.mock import MagicMock, patch

import dns.exception
import pytest

from cybersentinel.red_team.models import ScenarioProtocol
from cybersentinel.red_team.scenario_manager import ScenarioManager
from cybersentinel.red_team.traffic_simulator import (
    AttemptRecord,
    TrafficSimulator,
)


@pytest.fixture
def simulator():
    return TrafficSimulator()


@pytest.fixture
def tcp_scenario():
    scenario_path = (
        Path(__file__).resolve().parents[2]
        / "config"
        / "scenarios"
        / "tcp_connection_attempts.json"
    )
    return ScenarioManager().load_scenario(scenario_path)


def test_tcp_connection_success(simulator):
    with patch(
        "cybersentinel.red_team.traffic_simulator.socket.socket"
    ) as mock_socket:
        connection = mock_socket.return_value.__enter__.return_value
        connection.connect_ex.return_value = 0

        outcome = simulator._tcp_attempt(
            "127.0.0.1", 8080, 1.0
        )

    assert outcome[0] == "connected"
    assert outcome[1] is True
    connection.connect_ex.assert_called_once_with(
        ("127.0.0.1", 8080)
    )
    connection.settimeout.assert_called_once_with(1.0)


def test_tcp_connection_refused(simulator):
    with patch(
        "cybersentinel.red_team.traffic_simulator.socket.socket"
    ) as mock_socket:
        connection = mock_socket.return_value.__enter__.return_value
        connection.connect_ex.return_value = errno.ECONNREFUSED

        outcome = simulator._tcp_attempt(
            "127.0.0.1", 8080, 1.0
        )

    assert outcome[0] == "connection_refused"
    assert outcome[1] is False


def test_dns_response_success(simulator):
    mock_response = MagicMock()
    mock_response.rcode.return_value = 0

    with (
        patch(
            "cybersentinel.red_team.traffic_simulator.dns.message.make_query"
        ) as mock_query,
        patch(
            "cybersentinel.red_team.traffic_simulator.dns.query.udp",
            return_value=mock_response,
        ) as mock_udp,
        patch(
            "cybersentinel.red_team.traffic_simulator.dns.rcode.to_text",
            return_value="NOERROR",
        ),
    ):
        outcome = simulator._dns_attempt(
            "127.0.0.1", 53535, "test.example", "A", 1.0
        )

    assert outcome[0] == "response_received"
    assert outcome[1] is True
    mock_query.assert_called_once_with("test.example", "A")
    mock_udp.assert_called_once()


def test_dns_timeout_is_recorded_as_failure(simulator):
    scenario = MagicMock()
    scenario.protocol = ScenarioProtocol.DNS
    scenario.target_port = 53535
    scenario.query.name = "test.example"
    scenario.query.record_type = "A"

    with patch.object(
        simulator,
        "_dns_attempt",
        side_effect=dns.exception.Timeout,
    ):
        record = simulator._execute_attempt(
            scenario, "127.0.0.1", 1, 1.0
        )

    assert record.successful is False
    assert record.outcome == "error"
    assert "Timeout" in record.details


def test_http_response_success(simulator):
    mock_response = MagicMock()
    mock_response.status = 200

    with patch(
        "cybersentinel.red_team.traffic_simulator.http.client.HTTPConnection"
    ) as mock_http:
        connection = mock_http.return_value
        connection.getresponse.return_value = mock_response

        outcome = simulator._http_attempt(
            "127.0.0.1", 8080, "GET", "/health", 1.0
        )

    assert outcome[0] == "response_received"
    assert outcome[1] is True
    connection.request.assert_called_once_with("GET", "/health")
    connection.close.assert_called_once()


def test_http_connection_failure(simulator):
    scenario = MagicMock()
    scenario.protocol = ScenarioProtocol.HTTP
    scenario.target_port = 8080
    scenario.request.method = "GET"
    scenario.request.path = "/health"

    with patch.object(
        simulator,
        "_http_attempt",
        side_effect=ConnectionRefusedError,
    ):
        record = simulator._execute_attempt(
            scenario, "127.0.0.1", 1, 1.0
        )

    assert record.successful is False
    assert record.outcome == "error"


def test_run_rejects_unauthorized_target(
    simulator, tcp_scenario, tmp_path
):
    authorization_path = tmp_path / "authorization.json"
    authorization_path.write_text(
        '{"config_version": "1.0", "targets": []}',
        encoding="utf-8",
    )

    with patch.object(
        simulator, "_execute_attempt"
    ) as mock_execute:
        with pytest.raises(Exception):
            simulator.run(tcp_scenario, authorization_path)

    mock_execute.assert_not_called()


def test_run_records_attempt_statistics(
    simulator, tcp_scenario, tmp_path
):
    authorization_path = tmp_path / "authorization.json"
    authorization_path.write_text(
        """
        {
            "config_version": "1.0",
            "targets": [
                {
                    "target_id": "local-lab",
                    "description": "Local test target",
                    "address": "127.0.0.1",
                    "allowed_services": [
                        {
                            "protocol": "TCP",
                            "ports": [8080]
                        }
                    ]
                }
            ]
        }
        """,
        encoding="utf-8",
    )

    outcomes = [
    ("connected", True, "Connected."),
    ("connection_refused", False, "Refused."),
    ("connected", True, "Connected."),
    ("connection_refused", False, "Refused."),
    ("connected", True, "Connected."),
    ]

    records = [
        AttemptRecord(
            attempt_number=number,
            started_at="2026-12-21T10:00:00.000Z",
            completed_at="2026-12-21T10:00:01.000Z",
            outcome=outcome,
            successful=successful,
            details=details,
        )
        for number, (outcome, successful, details)
        in enumerate(outcomes, start=1)
    ]

    with (
        patch.object(
            simulator,
            "_execute_attempt",
            side_effect=records,
        ),
        patch(
            "cybersentinel.red_team.traffic_simulator.time.sleep"
        ),
    ):
        result = simulator.run(
            tcp_scenario,
            authorization_path,
        )

    assert result.attempted_count == 5
    assert result.successful_send_count == 3
    assert result.failed_send_count == 2
    assert result.status == "completed"


def test_unexpected_programming_error_is_not_swallowed(simulator):
    scenario = MagicMock()
    scenario.protocol = ScenarioProtocol.TCP
    scenario.target_port = 8080

    with patch.object(
        simulator,
        "_tcp_attempt",
        side_effect=RuntimeError("Unexpected programming error"),
    ):
        with pytest.raises(RuntimeError):
            simulator._execute_attempt(
                scenario, "127.0.0.1", 1, 1.0
            )
