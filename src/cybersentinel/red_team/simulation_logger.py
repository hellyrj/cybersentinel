
"""Build and validate simulation manifests for CyberSentinel."""

from typing import Any
from uuid import uuid4

from cybersentinel.red_team.models import Scenario
from cybersentinel.red_team.traffic_simulator import SimulationRun
from cybersentinel.shared.validation import validate_record


class SimulationLoggingError(ValueError):
    """Raised when a simulation run cannot produce a consistent manifest."""


class SimulationLogger:
    """Convert a scenario execution result into a validated manifest."""

    SCHEMA_VERSION = "1.0"

    def create_manifest(
        self,
        scenario: Scenario,
        run: SimulationRun,
    ) -> dict[str, Any]:
        """
        Build and validate a simulation manifest.

        The manifest contains aggregate statistics only. Individual attempt
        records remain in the SimulationRun and are not exported here.
        """

        self._validate_run_consistency(scenario, run)

        manifest: dict[str, Any] = {
            "schema_version": self.SCHEMA_VERSION,
            "simulation_id": str(uuid4()),
            "scenario_id": scenario.scenario_id,
            "scenario_name": scenario.name,
            "protocol": scenario.protocol.value,
            "target": {
                "ip": run.target_ip,
                "port": run.target_port,
            },
            "started_at": run.started_at,
            "ended_at": run.ended_at,
            "status": run.status,
            "statistics": {
                "attempted_count": run.attempted_count,
                "successful_send_count": run.successful_send_count,
                "failed_send_count": run.failed_send_count,
            },
        }

        if scenario.description is not None:
            manifest["description"] = scenario.description

        # Raises DataValidationError if the manifest violates the contract.
        validate_record("simulation", manifest)

        return manifest

    @staticmethod
    def _validate_run_consistency(
        scenario: Scenario,
        run: SimulationRun,
    ) -> None:
        """Check relationships between the scenario and execution result."""

        if scenario.scenario_id != run.scenario_id:
            raise SimulationLoggingError(
                "Scenario ID does not match the simulation run."
            )

        if run.attempted_count != len(run.attempts):
            raise SimulationLoggingError(
                "Attempted count does not match the number of attempt records."
            )

        if run.successful_send_count + run.failed_send_count != run.attempted_count:
            raise SimulationLoggingError(
                "Successful and failed counts do not add up to attempted count."
            )

        actual_successful = sum(
            attempt.successful for attempt in run.attempts
        )
        actual_failed = sum(
            not attempt.successful for attempt in run.attempts
        )

        if actual_successful != run.successful_send_count:
            raise SimulationLoggingError(
                "Successful count does not match the attempt records."
            )

        if actual_failed != run.failed_send_count:
            raise SimulationLoggingError(
                "Failed count does not match the attempt records."
            )
