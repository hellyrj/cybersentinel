
from copy import deepcopy
from uuid import uuid4

import pytest

from cybersentinel.shared.integrity import (
    DataIntegrityError,
    validate_alert_integrity,
    validate_evaluation_integrity,
    validate_simulation_integrity,
)


def uid():
    return str(uuid4())


@pytest.fixture
def records():
    simulation_id = uid()
    event_id = uid()
    alert_id = uid()

    simulation = {
        "simulation_id": simulation_id,
        "started_at": "2026-12-18T09:00:00Z",
        "ended_at": "2026-12-18T09:01:00Z",
        "statistics": {
            "attempted_count": 2,
            "successful_send_count": 2,
            "failed_send_count": 0,
        },
    }

    event = {
        "event_id": event_id,
    }

    alert = {
        "alert_id": alert_id,
        "event_ids": [event_id],
        "evidence": [
            {
                "description": "Observed suspicious TCP activity.",
                "event_ids": [event_id],
            }
        ],
    }

    evaluation = {
        "simulation_id": simulation_id,
        "correlation_status": "matched",
        "attempted_activity": {
            "attempted_count": 2,
        },
        "observed_activity": {
            "observed_count": 1,
            "event_ids": [event_id],
        },
        "detection_result": {
            "outcome": "detected",
            "detected_count": 1,
            "alert_ids": [alert_id],
        },
        "metrics": {
            "observation_rate": 0.5,
            "detection_rate": 1.0,
        },
    }

    return {
        "simulation": simulation,
        "events": [event],
        "alerts": [alert],
        "evaluation": evaluation,
    }


def test_valid_simulation_passes(records):
    validate_simulation_integrity(records["simulation"])


def test_simulation_with_inconsistent_statistics_fails(records):
    simulation = deepcopy(records["simulation"])
    simulation["statistics"]["failed_send_count"] = 1

    with pytest.raises(DataIntegrityError):
        validate_simulation_integrity(simulation)


def test_simulation_with_reversed_timestamps_fails(records):
    simulation = deepcopy(records["simulation"])
    simulation["started_at"] = "2026-12-18T10:00:00Z"

    with pytest.raises(DataIntegrityError):
        validate_simulation_integrity(simulation)


def test_valid_alert_passes(records):
    validate_alert_integrity(
        records["alerts"][0],
        records["events"],
    )


def test_alert_referencing_unknown_event_fails(records):
    alert = deepcopy(records["alerts"][0])
    alert["event_ids"] = [uid()]

    with pytest.raises(DataIntegrityError):
        validate_alert_integrity(alert, records["events"])


def test_valid_evaluation_passes(records):
    validate_evaluation_integrity(
        records["evaluation"],
        records["simulation"],
        records["events"],
        records["alerts"],
    )


def test_evaluation_with_wrong_observed_count_fails(records):
    evaluation = deepcopy(records["evaluation"])
    evaluation["observed_activity"]["observed_count"] = 5

    with pytest.raises(DataIntegrityError):
        validate_evaluation_integrity(
            evaluation,
            records["simulation"],
            records["events"],
            records["alerts"],
        )


def test_evaluation_with_wrong_detection_rate_fails(records):
    evaluation = deepcopy(records["evaluation"])
    evaluation["metrics"]["detection_rate"] = 0.5

    with pytest.raises(DataIntegrityError):
        validate_evaluation_integrity(
            evaluation,
            records["simulation"],
            records["events"],
            records["alerts"],
        )


def test_evaluation_with_unknown_alert_fails(records):
    evaluation = deepcopy(records["evaluation"])
    evaluation["detection_result"]["alert_ids"] = [uid()]

    with pytest.raises(DataIntegrityError):
        validate_evaluation_integrity(
            evaluation,
            records["simulation"],
            records["events"],
            records["alerts"],
        )


def test_evaluation_with_wrong_simulation_fails(records):
    evaluation = deepcopy(records["evaluation"])
    evaluation["simulation_id"] = uid()

    with pytest.raises(DataIntegrityError):
        validate_evaluation_integrity(
            evaluation,
            records["simulation"],
            records["events"],
            records["alerts"],
        )
