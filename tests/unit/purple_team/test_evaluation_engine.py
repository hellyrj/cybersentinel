"""Unit tests for Purple Team evaluation."""

from datetime import datetime, timezone
from uuid import uuid4

import pytest

from cybersentinel.purple_team.evaluation_engine import (
    EvaluationEngine,
    EvaluationError,
)


def make_simulation(
    attempted_count=3,
    status="completed",
):
    """Create a valid simulation manifest."""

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
        "status": status,
        "statistics": {
            "attempted_count": attempted_count,
            "successful_send_count": attempted_count,
            "failed_send_count": 0,
        },
    }


def make_event(source_port=50000):
    """Create a valid DNS network event."""

    return {
        "schema_version": "1.0",
        "event_id": str(uuid4()),
        "capture_session_id": str(uuid4()),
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
    """Create a valid alert referencing the supplied events."""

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


class TestEvaluationEngine:
    """Tests for EvaluationEngine."""

    def setup_method(self):
        self.engine = EvaluationEngine()

    def test_all_activity_observed_and_detected(self):
        simulation = make_simulation()
        events = [
            make_event(50000),
            make_event(50001),
            make_event(50002),
        ]
        alert = make_alert(
            [event["event_id"] for event in events]
        )

        result = self.engine.evaluate(
            simulation,
            events,
            [alert],
        )

        assert result["correlation_status"] == "matched"
        assert result["observed_activity"]["observed_count"] == 3
        assert result["detection_result"]["outcome"] == "detected"
        assert result["detection_result"]["detected_count"] == 3
        assert result["metrics"]["observation_rate"] == 1.0
        assert result["metrics"]["detection_rate"] == 1.0
        assert result["detection_result"]["alert_ids"] == [
            alert["alert_id"]
        ]

    def test_partially_observed_and_detected(self):
        simulation = make_simulation(attempted_count=3)
        events = [
            make_event(50000),
            make_event(50001),
        ]
        alert = make_alert([events[0]["event_id"]])

        result = self.engine.evaluate(
            simulation,
            events,
            [alert],
        )

        assert result["correlation_status"] == "partial"
        assert result["observed_activity"]["observed_count"] == 2
        assert result["detection_result"]["outcome"] == "detected"
        assert result["detection_result"]["detected_count"] == 1
        assert result["metrics"]["observation_rate"] == pytest.approx(
            2 / 3
        )
        assert result["metrics"]["detection_rate"] == 0.5

    def test_observed_activity_without_detection(self):
        simulation = make_simulation(attempted_count=1)
        events = [make_event()]

        result = self.engine.evaluate(
            simulation,
            events,
            [],
        )

        assert result["correlation_status"] == "matched"
        assert result["detection_result"]["outcome"] == (
            "observed_not_detected"
        )
        assert result["detection_result"]["detected_count"] == 0
        assert result["metrics"]["detection_rate"] == 0.0

    def test_no_matching_events_produces_unmatched_result(self):
        simulation = make_simulation()

        result = self.engine.evaluate(
            simulation,
            [],
            [],
        )

        assert result["correlation_status"] == "unmatched"
        assert result["observed_activity"]["observed_count"] == 0
        assert result["detection_result"]["outcome"] == "not_observed"
        assert result["metrics"]["observation_rate"] == 0.0
        assert result["metrics"]["detection_rate"] is None

    def test_incomplete_simulation_is_inconclusive(self):
        simulation = make_simulation(
            attempted_count=3,
            status="partial",
        )
        events = [make_event()]

        result = self.engine.evaluate(
            simulation,
            events,
            [],
        )

        assert result["correlation_status"] == "inconclusive"
        assert result["detection_result"]["outcome"] == "inconclusive"
        assert result["observed_activity"]["observed_count"] == 1
        assert result["metrics"]["observation_rate"] == pytest.approx(
            1 / 3
        )
        assert any(
            "incomplete" in limitation.lower()
            for limitation in result["limitations"]
        )

    def test_unrelated_alert_is_ignored(self):
        simulation = make_simulation(attempted_count=1)
        event = make_event()

        unrelated_alert = make_alert([str(uuid4())])

        result = self.engine.evaluate(
            simulation,
            [event],
            [unrelated_alert],
        )

        assert result["detection_result"]["outcome"] == (
            "observed_not_detected"
        )
        assert result["detection_result"]["detected_count"] == 0
        assert result["detection_result"]["alert_ids"] == []

    def test_alert_with_mixed_event_ids_counts_only_correlated_events(self):
        simulation = make_simulation(attempted_count=1)
        event = make_event()

        unrelated_event_id = str(uuid4())
        alert = make_alert([
            event["event_id"],
            unrelated_event_id,
        ])

        result = self.engine.evaluate(
            simulation,
            [event],
            [alert],
        )

        assert result["detection_result"]["detected_count"] == 1
        assert result["detection_result"]["alert_ids"] == [
            alert["alert_id"]
        ]

    def test_multiple_alerts_do_not_double_count_same_event(self):
        simulation = make_simulation(attempted_count=1)
        event = make_event()

        first_alert = make_alert([event["event_id"]])
        second_alert = make_alert([event["event_id"]])

        result = self.engine.evaluate(
            simulation,
            [event],
            [first_alert, second_alert],
        )

        assert result["detection_result"]["detected_count"] == 1
        assert len(result["detection_result"]["alert_ids"]) == 2
        assert result["metrics"]["detection_rate"] == 1.0

    def test_zero_attempt_simulation_is_inconclusive(self):
        simulation = make_simulation(attempted_count=0)

        result = self.engine.evaluate(
            simulation,
            [],
            [],
        )

        assert result["correlation_status"] == "inconclusive"
        assert result["detection_result"]["outcome"] == "inconclusive"
        assert result["metrics"]["observation_rate"] is None
        assert result["metrics"]["detection_rate"] is None

    def test_rejects_more_correlated_events_than_attempts(self):
        simulation = make_simulation(attempted_count=1)
        events = [
            make_event(50000),
            make_event(50001),
        ]

        with pytest.raises(
            EvaluationError,
            match="More operations were correlated",
        ):
            self.engine.evaluate(simulation, events, [])

    def test_rejects_invalid_alert(self):
        simulation = make_simulation(attempted_count=1)
        alert = make_alert([str(uuid4())])
        alert["severity"] = "invalid"

        with pytest.raises(
            EvaluationError,
            match="Invalid alert",
        ):
            self.engine.evaluate(simulation, [], [alert])

    def test_rejects_duplicate_alert_ids(self):
        simulation = make_simulation(attempted_count=1)
        event = make_event()

        first_alert = make_alert([event["event_id"]])
        second_alert = make_alert([event["event_id"]])
        second_alert["alert_id"] = first_alert["alert_id"]

        with pytest.raises(
            EvaluationError,
            match="Duplicate alert ID",
        ):
            self.engine.evaluate(
                simulation,
                [event],
                [first_alert, second_alert],
            )

    def test_rejects_naive_evaluation_timestamp(self):
        simulation = make_simulation()

        naive_datetime = datetime(2026, 12, 31, 10, 0, 0)

        with pytest.raises(
            EvaluationError,
            match="timezone-aware",
        ):
            self.engine.evaluate(
                simulation,
                [],
                [],
                evaluated_at=naive_datetime,
            )

    def test_normalizes_evaluation_timestamp_to_utc(self):
        simulation = make_simulation()

        timestamp = datetime(
            2026, 12, 31, 13, 0, 0,
            tzinfo=timezone.utc,
        )

        result = self.engine.evaluate(
            simulation,
            [],
            [],
            evaluated_at=timestamp,
        )

        assert result["evaluated_at"] == "2026-12-31T13:00:00Z"

    def test_rejects_invalid_simulation(self):
        simulation = make_simulation()
        simulation["protocol"] = "INVALID"

        with pytest.raises(EvaluationError):
            self.engine.evaluate(simulation, [], [])

    def test_rejects_non_sequence_events(self):
        simulation = make_simulation()

        with pytest.raises(EvaluationError):
            self.engine.evaluate(
                simulation,
                "not events",
                [],
            )

    def test_rejects_non_sequence_alerts(self):
        simulation = make_simulation()

        with pytest.raises(EvaluationError):
            self.engine.evaluate(
                simulation,
                [],
                "not alerts",
            )
