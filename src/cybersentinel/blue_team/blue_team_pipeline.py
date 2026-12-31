
"""Orchestration pipeline for the Blue Team security analysis workflow."""

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from cybersentinel.blue_team.alerting.alert_manager import AlertManager
from cybersentinel.blue_team.alerting.alert_store import SQLiteAlertStore
from cybersentinel.blue_team.detection.engine import DetectionEngine
from cybersentinel.blue_team.detection.models import DetectionContext, DetectionFinding
from cybersentinel.blue_team.event_store import SQLiteEventStore
from cybersentinel.blue_team.network_event_pipeline import (
    NetworkEventPipeline,
    NetworkEventPipelineResult,
)


@dataclass(frozen=True, slots=True)
class BlueTeamPipelineResult:
    """Summary of one complete Blue Team analysis run."""

    network_result: NetworkEventPipelineResult
    events_stored: int
    events_analyzed: int
    findings: tuple[DetectionFinding, ...]
    alerts_stored: tuple[dict, ...]

    @property
    def findings_created(self) -> int:
        """Return the number of detection findings."""
        return len(self.findings)

    @property
    def alerts_created(self) -> int:
        """Return the number of alerts successfully persisted."""
        return len(self.alerts_stored)


class BlueTeamPipeline:
    """Coordinate packet processing, detection, and alert persistence."""

    def __init__(
        self,
        network_pipeline: NetworkEventPipeline,
        event_store: SQLiteEventStore,
        detection_engine: DetectionEngine,
        alert_manager: AlertManager,
        alert_store: SQLiteAlertStore,
    ) -> None:
        dependencies = {
            "network_pipeline": (network_pipeline, NetworkEventPipeline),
            "event_store": (event_store, SQLiteEventStore),
            "detection_engine": (detection_engine, DetectionEngine),
            "alert_manager": (alert_manager, AlertManager),
            "alert_store": (alert_store, SQLiteAlertStore),
        }

        for name, (value, expected_type) in dependencies.items():
            if not isinstance(value, expected_type):
                raise TypeError(
                    f"{name} must be an instance of "
                    f"{expected_type.__name__}."
                )

        self.network_pipeline = network_pipeline
        self.event_store = event_store
        self.detection_engine = detection_engine
        self.alert_manager = alert_manager
        self.alert_store = alert_store

    def process_pcap(
        self,
        file_path: str | Path,
        capture_session_id: str,
    ) -> BlueTeamPipelineResult:
        """Process a PCAP, detect suspicious activity, and store alerts."""

        # 1. Convert captured packets into validated network events.
        network_result = self.network_pipeline.process_pcap(
            file_path=str(file_path),
            capture_session_id=capture_session_id,
        )

        # 2. Persist the generated events.
        events_stored = self.event_store.store_events(
            network_result.events
        )

        # 3. Load all observations belonging to this capture session.
        session_events = self.event_store.query_events(
            capture_session_id=capture_session_id
        )

        # 4. Analyze observed network evidence.
        context = DetectionContext(
            events=session_events,
            analyzed_at=datetime.now(timezone.utc),
        )

        findings = self.detection_engine.analyze(context)

        # 5. Convert findings into alerts and persist them
        # using stable fingerprints for cross-session deduplication.
        stored_alerts = []

        for finding in findings:
            fingerprint = self.alert_manager.fingerprint_for(finding)

            alert = self.alert_manager.create_alert(finding)

            if alert is None:
                continue

            inserted = self.alert_store.store_alert(
                alert,
                deduplication_key=fingerprint,
            )

            if inserted:
                stored_alerts.append(alert)

        return BlueTeamPipelineResult(
            network_result=network_result,
            events_stored=events_stored,
            events_analyzed=len(session_events),
            findings=tuple(findings),
            alerts_stored=tuple(stored_alerts),
        )
