
"""Unit tests for the Red Team pipeline."""

from pathlib import Path
from unittest.mock import Mock

import pytest

from cybersentinel.red_team.pipeline import RedTeamPipeline


@pytest.fixture
def components():
    scenario_manager = Mock()
    traffic_simulator = Mock()
    simulation_logger = Mock()
    manifest_exporter = Mock()

    return (
        scenario_manager,
        traffic_simulator,
        simulation_logger,
        manifest_exporter,
    )


@pytest.fixture
def pipeline(components):
    return RedTeamPipeline(
        scenario_manager=components[0],
        traffic_simulator=components[1],
        simulation_logger=components[2],
        manifest_exporter=components[3],
    )


def test_pipeline_executes_all_components(
    pipeline,
    components,
    tmp_path: Path,
):
    scenario_manager, simulator, logger, exporter = components

    scenario = Mock()
    simulation_run = Mock()
    manifest = {"simulation_id": "test-simulation"}
    export_result = Mock()

    scenario_manager.load_scenario.return_value = scenario
    simulator.run.return_value = simulation_run
    logger.create_manifest.return_value = manifest
    exporter.export.return_value = export_result

    result = pipeline.run(
        scenario_path="config/scenarios/tcp_connection_attempts.json",
        authorization_path="config/authorized_targets.json",
        output_directory=tmp_path,
    )

    scenario_manager.load_scenario.assert_called_once_with(
        "config/scenarios/tcp_connection_attempts.json"
    )

    simulator.run.assert_called_once_with(
        scenario=scenario,
        authorization_path="config/authorized_targets.json",
    )

    logger.create_manifest.assert_called_once_with(
        scenario=scenario,
        run=simulation_run,
    )

    exporter.export.assert_called_once_with(
        manifest=manifest,
        output_directory=tmp_path,
    )

    assert result.scenario is scenario
    assert result.simulation_run is simulation_run
    assert result.manifest is manifest
    assert result.export is export_result


def test_pipeline_stops_if_scenario_loading_fails(
    pipeline,
    components,
    tmp_path: Path,
):
    scenario_manager, simulator, logger, exporter = components

    scenario_manager.load_scenario.side_effect = ValueError(
        "Invalid scenario"
    )

    with pytest.raises(ValueError, match="Invalid scenario"):
        pipeline.run(
            "invalid.json",
            "config/authorized_targets.json",
            tmp_path,
        )

    simulator.run.assert_not_called()
    logger.create_manifest.assert_not_called()
    exporter.export.assert_not_called()


def test_pipeline_stops_if_simulation_fails(
    pipeline,
    components,
    tmp_path: Path,
):
    scenario_manager, simulator, logger, exporter = components

    scenario = Mock()
    scenario_manager.load_scenario.return_value = scenario

    simulator.run.side_effect = PermissionError(
        "Target is not authorized"
    )

    with pytest.raises(
        PermissionError,
        match="not authorized",
    ):
        pipeline.run(
            "config/scenarios/tcp_connection_attempts.json",
            "config/authorized_targets.json",
            tmp_path,
        )

    logger.create_manifest.assert_not_called()
    exporter.export.assert_not_called()


def test_pipeline_stops_if_manifest_creation_fails(
    pipeline,
    components,
    tmp_path: Path,
):
    scenario_manager, simulator, logger, exporter = components

    scenario = Mock()
    simulation_run = Mock()

    scenario_manager.load_scenario.return_value = scenario
    simulator.run.return_value = simulation_run

    logger.create_manifest.side_effect = ValueError(
        "Invalid simulation statistics"
    )

    with pytest.raises(
        ValueError,
        match="Invalid simulation statistics",
    ):
        pipeline.run(
            "config/scenarios/tcp_connection_attempts.json",
            "config/authorized_targets.json",
            tmp_path,
        )

    exporter.export.assert_not_called()


def test_pipeline_propagates_export_failure(
    pipeline,
    components,
    tmp_path: Path,
):
    scenario_manager, simulator, logger, exporter = components

    scenario = Mock()
    simulation_run = Mock()
    manifest = {"simulation_id": "test-simulation"}

    scenario_manager.load_scenario.return_value = scenario
    simulator.run.return_value = simulation_run
    logger.create_manifest.return_value = manifest

    exporter.export.side_effect = OSError("Disk unavailable")

    with pytest.raises(OSError, match="Disk unavailable"):
        pipeline.run(
            "config/scenarios/tcp_connection_attempts.json",
            "config/authorized_targets.json",
            tmp_path,
        )
