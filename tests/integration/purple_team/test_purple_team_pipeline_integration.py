"""Integration tests for the complete Purple Team pipeline."""

import json
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

import pytest

from cybersentinel.blue_team.alerting.alert_store import SQLiteAlertStore
from cybersentinel.blue_team.event_store import SQLiteEventStore
from cybersentinel.purple_team.evaluation_engine import EvaluationEngine
from cybersentinel.purple_team.evaluation_exporter import EvaluationExporter
from cybersentinel.purple_team.pipeline import (
    PurpleTeamPipeline,
    PurpleTeamPipelineError,
)


EVALUATED_AT = datetime(
    2026, 12, 31, 10, 1, 0, tzinfo=timezone.utc
)


def make_simulation(attempted_count=1):
    return {
        "schema_version": "1.0",
        "simulation_id": str(uuid4()),
        "scenario_id": "TS-02",
        "scenario_name": "DNS test scenario",
        "protocol": "DNS",
        "target": {
            "ip": "127.0.0.1",
            "port": 53535,
        },
        "started_at": "2026-12-31T10:00:00Z",
        "ended_at": "2026-12-31T10:00:10Z",
        "status": "completed",
        "statistics": {
            "attempted_count": attempted_count,
            "successful_send_count": attempted_count,
            "failed_send_count": 0,
        },
    }


def make_event(capture_session_id, source_port=50000):
    return {
        "schema_version": "1.0",
        "event_id": str(uuid4()),
        "capture_session_id": capture_session_id,
        "observed_at": "2026-12-31T10:00:05Z",
        "source": {
            "ip": "127.0.0.1",
            "port": source_port,
        },
        "destination": {
            "ip": "127.0.0.1",
            "port": 53535,
        },
        "transport_protocol": "UDP",
        "application_protocol": "DNS",
        "event_type": "dns_query",
        "protocol_metadata": {
            "dns_query_name": "example.test",
            "dns_query_type": "A",
        },
    }


def make_alert(event_ids):
    return {
        "schema_version": "1.0",
        "alert_id": str(uuid4()),
        "rule_id": "DNS-001",
        "rule_version": "1.0.0",
        "severity": "medium",
        "title": "DNS Query Burst",
        "description": "A DNS query burst was detected.",
        "detected_at": "2026-12-31T10:00:10Z",
        "event_ids": list(event_ids),
        "evidence": [
            {
                "description": "DNS queries exceeded the threshold.",
                "event_ids": list(event_ids),
            }
        ],
    }


@pytest.fixture
def stores(tmp_path):
    event_store = SQLiteEventStore(tmp_path / "events.db")
    alert_store = SQLiteAlertStore(tmp_path / "alerts.db")

    yield event_store, alert_store

    event_store.close()
    alert_store.close()


@pytest.fixture
def pipeline(stores):
    event_store, alert_store = stores

    return PurpleTeamPipeline(
        event_store=event_store,
        alert_store=alert_store,
        evaluation_engine=EvaluationEngine(),
        evaluation_exporter=EvaluationExporter(),
    )


def write_manifest(tmp_path, manifest):
    path = tmp_path / "simulation.json"
    path.write_text(
        json.dumps(manifest),
        encoding="utf-8",
    )
    return path


class TestPurpleTeamPipeline:
    def test_evaluates_and_exports_detected_activity(
        self, pipeline, stores, tmp_path
    ):
        event_store, alert_store = stores
        session_id = str(uuid4())

        event = make_event(session_id)
        event_store.store_event(event)

        alert = make_alert([event["event_id"]])
        alert_store.store_alert(alert)

        manifest = make_simulation()
        manifest_path = write_manifest(tmp_path, manifest)

        result = pipeline.evaluate(
            manifest_path=manifest_path,
            capture_session_id=session_id,
            output_directory=tmp_path / "evaluations",
            evaluated_at=EVALUATED_AT,
        )

        evaluation = result.evaluation

        assert result.events_loaded == 1
        assert result.alerts_loaded == 1
        assert evaluation["simulation_id"] == manifest["simulation_id"]
        assert evaluation["correlation_status"] == "matched"
        assert evaluation["observed_activity"]["observed_count"] == 1
        assert evaluation["detection_result"]["outcome"] == "detected"
        assert evaluation["detection_result"]["detected_count"] == 1

        assert result.export.evaluation_path.is_file()
        assert result.export.checksum_path.is_file()

        exported = json.loads(
            result.export.evaluation_path.read_text(encoding="utf-8")
        )
        assert exported == evaluation

    def test_ignores_events_from_other_capture_sessions(
        self, pipeline, stores, tmp_path
    ):
        event_store, _ = stores

        selected_session = str(uuid4())
        other_session = str(uuid4())

        event_store.store_event(make_event(other_session))

        manifest = make_simulation()
        manifest_path = write_manifest(tmp_path, manifest)

        result = pipeline.evaluate(
            manifest_path,
            selected_session,
            tmp_path / "evaluations",
            evaluated_at=EVALUATED_AT,
        )

        assert result.events_loaded == 0
        assert result.evaluation["correlation_status"] == "unmatched"
        assert result.evaluation["detection_result"]["outcome"] == (
            "not_observed"
        )

    def test_exports_unmatched_evaluation(
        self, pipeline, tmp_path
    ):
        session_id = str(uuid4())
        manifest = make_simulation()
        manifest_path = write_manifest(tmp_path, manifest)

        result = pipeline.evaluate(
            manifest_path,
            session_id,
            tmp_path / "evaluations",
            evaluated_at=EVALUATED_AT,
        )

        assert result.evaluation["correlation_status"] == "unmatched"
        assert result.evaluation["metrics"]["observation_rate"] == 0.0
        assert result.evaluation["metrics"]["detection_rate"] is None
        assert result.export.evaluation_path.is_file()

    def test_loads_alerts_across_multiple_pages(
        self, pipeline, stores
    ):
        _, alert_store = stores

        for _ in range(105):
            alert_store.store_alert(make_alert([str(uuid4())]))

        alerts = pipeline._load_alerts()

        assert len(alerts) == 105
        assert all("alert_id" in alert for alert in alerts)

    def test_rejects_invalid_capture_session_id(
        self, pipeline, tmp_path
    ):
        manifest_path = write_manifest(
            tmp_path,
            make_simulation(),
        )

        with pytest.raises(
            PurpleTeamPipelineError,
            match="valid UUID",
        ):
            pipeline.evaluate(
                manifest_path,
                "not-a-uuid",
                tmp_path / "evaluations",
            )

    def test_rejects_missing_manifest(
        self, pipeline, tmp_path
    ):
        with pytest.raises(
            PurpleTeamPipelineError,
            match="Could not load simulation manifest",
        ):
            pipeline.evaluate(
                tmp_path / "missing.json",
                str(uuid4()),
                tmp_path / "evaluations",
            )
