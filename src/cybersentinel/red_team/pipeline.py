
"""Orchestrate the complete CyberSentinel Red Team workflow."""

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cybersentinel.red_team.manifest_exporter import (
    ExportResult,
    ManifestExporter,
)
from cybersentinel.red_team.models import Scenario
from cybersentinel.red_team.scenario_manager import ScenarioManager
from cybersentinel.red_team.simulation_logger import SimulationLogger
from cybersentinel.red_team.traffic_simulator import (
    SimulationRun,
    TrafficSimulator,
)


@dataclass(frozen=True)
class RedTeamPipelineResult:
    """Complete result of one Red Team pipeline execution."""

    scenario: Scenario
    simulation_run: SimulationRun
    manifest: dict[str, Any]
    export: ExportResult


class RedTeamPipeline:
    """Coordinate scenario loading, execution, logging, and exporting."""

    def __init__(
        self,
        scenario_manager: ScenarioManager | None = None,
        traffic_simulator: TrafficSimulator | None = None,
        simulation_logger: SimulationLogger | None = None,
        manifest_exporter: ManifestExporter | None = None,
    ) -> None:
        self.scenario_manager = scenario_manager or ScenarioManager()
        self.traffic_simulator = traffic_simulator or TrafficSimulator()
        self.simulation_logger = simulation_logger or SimulationLogger()
        self.manifest_exporter = manifest_exporter or ManifestExporter()

    def run(
        self,
        scenario_path: str | Path,
        authorization_path: str | Path,
        output_directory: str | Path,
    ) -> RedTeamPipelineResult:
        """
        Execute and export one authorized Red Team scenario.

        The TrafficSimulator reloads and validates authorization immediately
        before network activity begins.
        """

        scenario = self.scenario_manager.load_scenario(scenario_path)

        simulation_run = self.traffic_simulator.run(
            scenario=scenario,
            authorization_path=authorization_path,
        )

        manifest = self.simulation_logger.create_manifest(
            scenario=scenario,
            run=simulation_run,
        )

        export = self.manifest_exporter.export(
            manifest=manifest,
            output_directory=Path(output_directory),
        )

        return RedTeamPipelineResult(
            scenario=scenario,
            simulation_run=simulation_run,
            manifest=manifest,
            export=export,
        )
