"""Orchestrate Purple Team simulation evaluation and export."""

import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any
from uuid import UUID

from cybersentinel.blue_team.alerting.alert_store import SQLiteAlertStore
from cybersentinel.blue_team.event_store import SQLiteEventStore
from cybersentinel.purple_team.evaluation_engine import EvaluationEngine
from cybersentinel.purple_team.evaluation_exporter import (
    EvaluationExporter,
    EvaluationExportResult,
)


class PurpleTeamPipelineError(Exception):
    """Raised when the Purple Team pipeline cannot complete."""


@dataclass(frozen=True, slots=True)
class PurpleTeamPipelineResult:
    """Summary of one completed Purple Team evaluation."""

    evaluation: dict[str, Any]
    events_loaded: int
    alerts_loaded: int
    export: EvaluationExportResult


class PurpleTeamPipeline:
    """Connect stored Blue Team evidence to Purple Team evaluation."""

    ALERT_PAGE_SIZE = 100

    def __init__(
        self,
        event_store: SQLiteEventStore,
        alert_store: SQLiteAlertStore,
        evaluation_engine: EvaluationEngine,
        evaluation_exporter: EvaluationExporter,
    ) -> None:
        dependencies = {
            "event_store": (event_store, SQLiteEventStore),
            "alert_store": (alert_store, SQLiteAlertStore),
            "evaluation_engine": (evaluation_engine, EvaluationEngine),
            "evaluation_exporter": (
                evaluation_exporter,
                EvaluationExporter,
            ),
        }

        for name, (dependency, expected_type) in dependencies.items():
            if not isinstance(dependency, expected_type):
                raise TypeError(
                    f"{name} must be a {expected_type.__name__}."
                )

        self.event_store = event_store
        self.alert_store = alert_store
        self.evaluation_engine = evaluation_engine
        self.evaluation_exporter = evaluation_exporter

    @staticmethod
    def _load_manifest(manifest_path: str | Path) -> dict[str, Any]:
        """Load a simulation manifest from JSON."""

        path = Path(manifest_path).expanduser()

        try:
            with path.open("r", encoding="utf-8") as file:
                manifest = json.load(file)
        except (OSError, json.JSONDecodeError) as exc:
            raise PurpleTeamPipelineError(
                f"Could not load simulation manifest: {exc}"
            ) from exc

        if not isinstance(manifest, dict):
            raise PurpleTeamPipelineError(
                "Simulation manifest must contain a JSON object."
            )

        return manifest

    @staticmethod
    def _validate_capture_session_id(value: str) -> str:
        """Ensure the requested capture session ID is a UUID."""

        if not isinstance(value, str):
            raise PurpleTeamPipelineError(
                "capture_session_id must be a UUID string."
            )

        try:
            return str(UUID(value))
        except ValueError as exc:
            raise PurpleTeamPipelineError(
                "capture_session_id must be a valid UUID."
            ) from exc

    def _load_alerts(self) -> list[dict[str, Any]]:
        """Retrieve all stored alerts, including later pages."""

        total = self.alert_store.count_alerts()
        alerts = []
        offset = 0

        while offset < total:
            page = self.alert_store.query_alerts(
                limit=min(self.ALERT_PAGE_SIZE, total - offset),
                offset=offset,
            )

            if not page:
                break

            for record in page:
                if not isinstance(record, dict) or "alert" not in record:
                    raise PurpleTeamPipelineError(
                        "Alert store returned an invalid alert record."
                    )

                alerts.append(record["alert"])

            offset += len(page)

        return alerts

    def evaluate(
        self,
        manifest_path: str | Path,
        capture_session_id: str,
        output_directory: str | Path,
        evaluated_at: datetime | None = None,
    ) -> PurpleTeamPipelineResult:
        """Evaluate one simulation against one capture session."""

        manifest = self._load_manifest(manifest_path)

        session_id = self._validate_capture_session_id(
            capture_session_id
        )

        try:
            events = self.event_store.query_events(
                capture_session_id=session_id
            )

            alerts = self._load_alerts()

            evaluation = self.evaluation_engine.evaluate(
                simulation=manifest,
                events=events,
                alerts=alerts,
                evaluated_at=evaluated_at,
            )

            export = self.evaluation_exporter.export(
                evaluation,
                output_directory,
            )

        except Exception as exc:
            if isinstance(exc, PurpleTeamPipelineError):
                raise

            raise PurpleTeamPipelineError(
                f"Purple Team evaluation failed: {exc}"
            ) from exc

        return PurpleTeamPipelineResult(
            evaluation=evaluation,
            events_loaded=len(events),
            alerts_loaded=len(alerts),
            export=export,
        )
