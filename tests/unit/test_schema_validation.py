from copy import deepcopy
from uuid import uuid4

import pytest

from cybersentinel.shared.validation import (
    DataValidationError,
    load_schema,
    validate_record,
)


def new_uuid() -> str:
    return str(uuid4())


@pytest.fixture
def valid_records():
    event_id = new_uuid()
    simulation_id = new_uuid()

    return {
        "simulation": {
            "schema_version": "1.0",
            "simulation_id": simulation_id,
            "scenario_id": "TS-01",
            "scenario_name": "TCP connection test",
            "protocol": "TCP",
            "target": {
                "ip": "192.168.1.10",
                "port": 8080
            },
            "started_at": "2026-12-18T09:00:00Z",
            "ended_at": "2026-12-18T09:01:00Z",
            "status": "completed",
            "statistics": {
                "attempted_count": 10,
                "successful_send_count": 10,
                "failed_send_count": 0
            }
        },

        "network_event": {
            "schema_version": "1.0",
            "event_id": event_id,
            "capture_session_id": new_uuid(),
            "observed_at": "2026-12-18T09:00:10Z",
            "source": {
                "ip": "192.168.1.20",
                "port": 50000
            },
            "destination": {
                "ip": "192.168.1.10",
                "port": 8080
            },
            "transport_protocol": "TCP",
            "application_protocol": None,
            "event_type": "tcp_packet",
            "protocol_metadata": {
                "tcp_flags": ["SYN"]
            }
        },

        "alert": {
            "schema_version": "1.0",
            "alert_id": new_uuid(),
            "rule_id": "TCP_SYN_RATE",
            "rule_version": "1.0.0",
            "severity": "medium",
            "title": "Repeated TCP connection attempts",
            "description": "Multiple TCP connection attempts were observed.",
            "detected_at": "2026-12-18T09:00:20Z",
            "event_ids": [event_id],
            "evidence": [
                {
                    "description": "Observed TCP SYN packets.",
                    "event_ids": [event_id],
                    "observed_value": 10,
                    "expected_value": 3
                }
            ]
        },

        "evaluation": {
            "schema_version": "1.0",
            "evaluation_id": new_uuid(),
            "simulation_id": simulation_id,
            "evaluated_at": "2026-12-18T09:02:00Z",
            "correlation_status": "matched",
            "attempted_activity": {
                "attempted_count": 10,
                "protocol": "TCP"
            },
            "observed_activity": {
                "observed_count": 10,
                "event_ids": [event_id]
            },
            "detection_result": {
                "outcome": "detected",
                "detected_count": 10,
                "alert_ids": []
            },
            "metrics": {
                "observation_rate": 1.0,
                "detection_rate": 1.0
            },
            "limitations": []
        }
    }


@pytest.mark.parametrize(
    "schema_name",
    ["simulation", "network_event", "alert", "evaluation"],
)
def test_valid_records_pass(schema_name, valid_records):
    validate_record(schema_name, valid_records[schema_name])


@pytest.mark.parametrize(
    "schema_name",
    ["simulation", "network_event", "alert", "evaluation"],
)
def test_missing_required_field_is_rejected(schema_name, valid_records):
    record = deepcopy(valid_records[schema_name])
    record.pop("schema_version")

    with pytest.raises(DataValidationError):
        validate_record(schema_name, record)


def test_invalid_simulation_ip_is_rejected(valid_records):
    record = deepcopy(valid_records["simulation"])
    record["target"]["ip"] = "not-an-ip-address"

    with pytest.raises(DataValidationError):
        validate_record("simulation", record)


def test_invalid_network_event_uuid_is_rejected(valid_records):
    record = deepcopy(valid_records["network_event"])
    record["event_id"] = "not-a-uuid"

    with pytest.raises(DataValidationError):
        validate_record("network_event", record)


def test_invalid_alert_severity_is_rejected(valid_records):
    record = deepcopy(valid_records["alert"])
    record["severity"] = "extreme"

    with pytest.raises(DataValidationError):
        validate_record("alert", record)


def test_invalid_evaluation_rate_is_rejected(valid_records):
    record = deepcopy(valid_records["evaluation"])
    record["metrics"]["observation_rate"] = 1.5

    with pytest.raises(DataValidationError):
        validate_record("evaluation", record)


def test_unknown_schema_is_rejected():
    with pytest.raises(ValueError):
        load_schema("unknown")
