"""Integration tests for the dashboard overview endpoint."""

import json

import pytest
from fastapi.testclient import TestClient

from cybersentinel.api import config
from cybersentinel.api.main import app


@pytest.fixture
def client():
    return TestClient(app)


@pytest.fixture
def simulation_exports(tmp_path, monkeypatch):
    """Create isolated Red Team simulation exports."""

    directory = tmp_path / "exports"

    records = [
        {
            "status": "completed",
            "statistics": {
                "attempted_count": 5,
                "successful_send_count": 5,
                "failed_send_count": 0,
            },
        },
        {
            "status": "completed",
            "statistics": {
                "attempted_count": 5,
                "successful_send_count": 0,
                "failed_send_count": 5,
            },
        },
        {
            "status": "failed",
            "statistics": {
                "attempted_count": 3,
                "successful_send_count": 2,
                "failed_send_count": 1,
            },
        },
        {
            "status": "completed",
            "statistics": "malformed",
        },
    ]

    for index, record in enumerate(records):
        export_directory = directory / f"simulation-{index}"
        export_directory.mkdir(parents=True)

        (export_directory / "simulation.json").write_text(
            json.dumps(record),
            encoding="utf-8",
        )

    monkeypatch.setattr(config, "EXPORTS_DIR", directory)
    monkeypatch.setattr(
        config,
        "EVALUATIONS_DIR",
        tmp_path / "evaluations",
    )
    monkeypatch.setattr(
        config,
        "EVENTS_DB",
        tmp_path / "missing-events.db",
    )
    monkeypatch.setattr(
        config,
        "ALERTS_DB",
        tmp_path / "missing-alerts.db",
    )

    return records


def test_overview_reports_distinct_simulation_metrics(
    client,
    simulation_exports,
):
    response = client.get("/api/overview")

    assert response.status_code == 200

    simulations = response.json()["simulations"]

    assert simulations == {
        "count": 4,
        "completed": 3,
        "attempted": 13,
        "successful_sends": 7,
        "failed_sends": 6,
    }


def test_overview_handles_missing_simulation_exports(
    client,
    tmp_path,
    monkeypatch,
):
    monkeypatch.setattr(
        config,
        "EXPORTS_DIR",
        tmp_path / "missing-exports",
    )
    monkeypatch.setattr(
        config,
        "EVALUATIONS_DIR",
        tmp_path / "missing-evaluations",
    )
    monkeypatch.setattr(
        config,
        "EVENTS_DB",
        tmp_path / "missing-events.db",
    )
    monkeypatch.setattr(
        config,
        "ALERTS_DB",
        tmp_path / "missing-alerts.db",
    )

    response = client.get("/api/overview")

    assert response.status_code == 200
    assert response.json()["simulations"] == {
        "count": 0,
        "completed": 0,
        "attempted": 0,
        "successful_sends": 0,
        "failed_sends": 0,
    }
