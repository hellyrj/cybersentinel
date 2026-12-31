"""Integration tests for the read-only Purple Team API."""

import hashlib
import json
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from cybersentinel.api import config
from cybersentinel.api.main import app


@pytest.fixture
def client():
    return TestClient(app)


@pytest.fixture
def evaluations_dir(tmp_path, monkeypatch):
    """Create isolated evaluation exports for API tests."""

    directory = tmp_path / "evaluations"
    directory.mkdir()

    records = [
        {
            "schema_version": "1.0",
            "evaluation_id": str(uuid4()),
            "simulation_id": str(uuid4()),
            "evaluated_at": "2026-12-31T10:00:00Z",
            "correlation_status": "matched",
            "attempted_activity": {
                "attempted_count": 25,
                "protocol": "TCP",
            },
            "observed_activity": {
                "observed_count": 24,
                "event_ids": [],
            },
            "detection_result": {
                "outcome": "detected",
                "detected_count": 20,
                "alert_ids": [],
            },
            "metrics": {
                "observation_rate": 0.96,
                "detection_rate": 0.83,
            },
            "limitations": [],
        },
        {
            "schema_version": "1.0",
            "evaluation_id": str(uuid4()),
            "simulation_id": str(uuid4()),
            "evaluated_at": "2026-12-31T11:00:00Z",
            "correlation_status": "partial",
            "attempted_activity": {
                "attempted_count": 10,
                "protocol": "DNS",
            },
            "observed_activity": {
                "observed_count": 5,
                "event_ids": [],
            },
            "detection_result": {
                "outcome": "observed_not_detected",
                "detected_count": 0,
                "alert_ids": [],
            },
            "metrics": {
                "observation_rate": 0.5,
                "detection_rate": 0.0,
            },
            "limitations": [],
        },
    ]

    for index, record in enumerate(records):
        export_directory = directory / record["evaluation_id"]
        export_directory.mkdir()

        evaluation_path = export_directory / "evaluation.json"
        evaluation_bytes = (
            json.dumps(record, indent=2, ensure_ascii=False) + "\n"
        ).encode("utf-8")

        evaluation_path.write_bytes(evaluation_bytes)

        if index == 0:
            digest = hashlib.sha256(evaluation_bytes).hexdigest()
            (export_directory / "SHA256SUMS").write_text(
                f"{digest}  evaluation.json\n",
                encoding="utf-8",
            )

        elif index == 1:
            (export_directory / "SHA256SUMS").write_text(
                f"{'0' * 64}  evaluation.json\n",
                encoding="utf-8",
            )

    monkeypatch.setattr(config, "EVALUATIONS_DIR", directory)

    return directory, records


def test_list_evaluations_returns_all_records(
    client, evaluations_dir
):
    response = client.get("/api/evaluations")

    data = response.json()

    assert response.status_code == 200
    assert data["count"] == 2
    assert len(data["evaluations"]) == 2
    assert data["evaluations"][0]["evaluated_at"] == (
        "2026-12-31T11:00:00Z"
    )


def test_list_evaluations_reports_integrity_status(
    client, evaluations_dir
):
    response = client.get("/api/evaluations")

    evaluations = {
        item["correlation_status"]: item
        for item in response.json()["evaluations"]
    }

    assert evaluations["matched"]["integrity_status"] == "valid"
    assert evaluations["partial"]["integrity_status"] == "invalid"


def test_list_evaluations_filters_by_correlation_status(
    client, evaluations_dir
):
    response = client.get(
        "/api/evaluations",
        params={"correlation_status": "matched"},
    )

    data = response.json()

    assert response.status_code == 200
    assert data["count"] == 1
    assert data["evaluations"][0]["correlation_status"] == "matched"


def test_list_evaluations_filters_by_detection_outcome(
    client, evaluations_dir
):
    response = client.get(
        "/api/evaluations",
        params={"detection_outcome": "detected"},
    )

    data = response.json()

    assert response.status_code == 200
    assert data["count"] == 1
    assert data["evaluations"][0]["detection_result"]["outcome"] == (
        "detected"
    )


def test_list_evaluations_filters_by_integrity_status(
    client, evaluations_dir
):
    response = client.get(
        "/api/evaluations",
        params={"integrity_status": "valid"},
    )

    data = response.json()

    assert response.status_code == 200
    assert data["count"] == 1
    assert data["evaluations"][0]["integrity_status"] == "valid"


def test_list_evaluations_supports_pagination(
    client, evaluations_dir
):
    response = client.get(
        "/api/evaluations",
        params={"limit": 1, "offset": 1},
    )

    data = response.json()

    assert response.status_code == 200
    assert data["count"] == 2
    assert data["limit"] == 1
    assert data["offset"] == 1
    assert len(data["evaluations"]) == 1


def test_list_evaluations_returns_empty_when_directory_missing(
    client, tmp_path, monkeypatch
):
    monkeypatch.setattr(
        config,
        "EVALUATIONS_DIR",
        tmp_path / "missing",
    )

    response = client.get("/api/evaluations")

    assert response.status_code == 200
    assert response.json()["count"] == 0
    assert response.json()["evaluations"] == []


def test_list_evaluations_rejects_invalid_correlation_status(
    client, evaluations_dir
):
    response = client.get(
        "/api/evaluations",
        params={"correlation_status": "unknown"},
    )

    assert response.status_code == 422


def test_list_evaluations_rejects_invalid_detection_outcome(
    client, evaluations_dir
):
    response = client.get(
        "/api/evaluations",
        params={"detection_outcome": "unknown"},
    )

    assert response.status_code == 422


def test_list_evaluations_rejects_invalid_integrity_status(
    client, evaluations_dir
):
    response = client.get(
        "/api/evaluations",
        params={"integrity_status": "unknown"},
    )

    assert response.status_code == 422


def test_list_evaluations_rejects_invalid_limit(
    client, evaluations_dir
):
    response = client.get(
        "/api/evaluations",
        params={"limit": 501},
    )

    assert response.status_code == 422


def test_list_evaluations_does_not_modify_exports(
    client, evaluations_dir
):
    directory, _ = evaluations_dir

    before = {
        path: path.read_bytes()
        for path in directory.rglob("*")
        if path.is_file()
    }

    response = client.get("/api/evaluations")

    after = {
        path: path.read_bytes()
        for path in directory.rglob("*")
        if path.is_file()
    }

    assert response.status_code == 200
    assert before == after
