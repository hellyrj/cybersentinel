
"""Tests for simulation manifest creation."""

from dataclasses import replace

import pytest

from cybersentinel.red_team.models import Scenario
from cybersentinel.red_team.scenario_manager import ScenarioManager
from cybersentinel.red_team.simulation_logger import (
    SimulationLogger,
    SimulationLoggingError,
)
from cybersentinel.red_team.traffic_simulator import (
    AttemptRecord,
    SimulationRun,
)
from cybersentinel.shared.validation import (
    DataValidationError,
    validate_record,
)


@pytest.fixture
def scenario() -> Scenario:
    return ScenarioManager().load_scenario(
        "config/scenarios/tcp_connection_attempts.json"
    )


@pytest.fixture
def simulation_run(scenario: Scenario) -> SimulationRun:
    attempts = [
        AttemptRecord(
            attempt_number=1,
            started_at="2026-12-23T10:00:00Z",
            completed_at="2026-12-23T10:00:01Z",
            outcome="connected",
            successful=True,
            details="Connection established.",
        ),
        AttemptRecord(
            attempt_number=2,
            started_at="2026-12-23T10:00:02Z",
            completed_at="2026-12-23T10:00:03Z",
            outcome="connection_refused",
            successful=False,
            details="Connection refused.",
        ),
    ]

    return SimulationRun(
        scenario_id=scenario.scenario_id,
        target_ip="127.0.0.1",
        target_port=scenario.target_port,
        started_at="2026-12-23T10:00:00Z",
        ended_at="2026-12-23T10:00:03Z",
        status="partial",
        attempted_count=2,
        successful_send_count=1,
        failed_send_count=1,
        attempts=attempts,
    )


@pytest.fixture
def logger() -> SimulationLogger:
    return SimulationLogger()


def test_creates_valid_manifest(
    logger: SimulationLogger,
    scenario: Scenario,
    simulation_run: SimulationRun,
) -> None:
    manifest = logger.create_manifest(scenario, simulation_run)

    validate_record("simulation", manifest)

    assert manifest["schema_version"] == "1.0"
    assert manifest["scenario_id"] == scenario.scenario_id
    assert manifest["scenario_name"] == scenario.name
    assert manifest["protocol"] == scenario.protocol.value
    assert manifest["target"]["ip"] == simulation_run.target_ip
    assert manifest["target"]["port"] == simulation_run.target_port


def test_generates_unique_simulation_ids(
    logger: SimulationLogger,
    scenario: Scenario,
    simulation_run: SimulationRun,
) -> None:
    first = logger.create_manifest(scenario, simulation_run)
    second = logger.create_manifest(scenario, simulation_run)

    assert first["simulation_id"] != second["simulation_id"]


def test_preserves_execution_statistics(
    logger: SimulationLogger,
    scenario: Scenario,
    simulation_run: SimulationRun,
) -> None:
    manifest = logger.create_manifest(scenario, simulation_run)

    assert manifest["statistics"] == {
        "attempted_count": 2,
        "successful_send_count": 1,
        "failed_send_count": 1,
    }


def test_includes_scenario_description(
    logger: SimulationLogger,
    scenario: Scenario,
    simulation_run: SimulationRun,
) -> None:
    manifest = logger.create_manifest(scenario, simulation_run)

    assert manifest["description"] == scenario.description


def test_rejects_mismatched_scenario_id(
    logger: SimulationLogger,
    scenario: Scenario,
    simulation_run: SimulationRun,
) -> None:
    mismatched_run = replace(
        simulation_run,
        scenario_id="TS-99",
    )

    with pytest.raises(
        SimulationLoggingError,
        match="Scenario ID",
    ):
        logger.create_manifest(scenario, mismatched_run)


def test_rejects_attempt_count_mismatch(
    logger: SimulationLogger,
    scenario: Scenario,
    simulation_run: SimulationRun,
) -> None:
    inconsistent_run = replace(
        simulation_run,
        attempted_count=3,
    )

    with pytest.raises(
        SimulationLoggingError,
        match="Attempted count",
    ):
        logger.create_manifest(scenario, inconsistent_run)


def test_rejects_inconsistent_successful_count(
    logger: SimulationLogger,
    scenario: Scenario,
    simulation_run: SimulationRun,
) -> None:
    inconsistent_run = replace(
        simulation_run,
        successful_send_count=2,
        failed_send_count=0,
    )

    with pytest.raises(
        SimulationLoggingError,
        match="Successful count",
    ):
        logger.create_manifest(scenario, inconsistent_run)


def test_rejects_inconsistent_failed_count(
    logger: SimulationLogger,
    scenario: Scenario,
    simulation_run: SimulationRun,
) -> None:
    inconsistent_run = replace(
        simulation_run,
        failed_send_count=2,
    )

    with pytest.raises(
        SimulationLoggingError,
        match="Successful and failed counts",
    ):
        logger.create_manifest(scenario, inconsistent_run)


def test_rejects_invalid_manifest_data(
    logger: SimulationLogger,
    scenario: Scenario,
    simulation_run: SimulationRun,
) -> None:
    invalid_run = replace(
        simulation_run,
        target_ip="not-an-ip-address",
    )

    with pytest.raises(DataValidationError):
        logger.create_manifest(scenario, invalid_run)


def test_manifest_does_not_contain_attempt_records(
    logger: SimulationLogger,
    scenario: Scenario,
    simulation_run: SimulationRun,
) -> None:
    manifest = logger.create_manifest(scenario, simulation_run)

    assert "attempts" not in manifest
    assert "attempt_records" not in manifest
