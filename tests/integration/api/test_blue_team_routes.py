"""Integration tests for the read-only Blue Team API."""

import json
import sqlite3

import pytest
from fastapi.testclient import TestClient

from cybersentinel.api import config
from cybersentinel.api.main import app


@pytest.fixture
def client():
    return TestClient(app)


@pytest.fixture
def databases(tmp_path, monkeypatch):
    """Create isolated SQLite databases for API tests."""

    events_db = tmp_path / "events.db"
    alerts_db = tmp_path / "alerts.db"

    with sqlite3.connect(events_db) as connection:
        connection.execute("""
            CREATE TABLE network_events (
                event_id TEXT PRIMARY KEY,
                capture_session_id TEXT NOT NULL,
                observed_at TEXT NOT NULL,
                transport_protocol TEXT NOT NULL,
                event_type TEXT NOT NULL,
                event_json TEXT NOT NULL
            )
        """)

        events = [
            {
                "event_id": "event-1",
                "capture_session_id": "session-1",
                "observed_at": "2026-12-31T10:00:00Z",
                "transport_protocol": "TCP",
                "event_type": "tcp_packet",
            },
            {
                "event_id": "event-2",
                "capture_session_id": "session-1",
                "observed_at": "2026-12-31T10:01:00Z",
                "transport_protocol": "UDP",
                "event_type": "dns_query",
            },
            {
                "event_id": "event-3",
                "capture_session_id": "session-2",
                "observed_at": "2026-12-31T10:02:00Z",
                "transport_protocol": "TCP",
                "event_type": "tcp_packet",
            },
        ]

        for event in events:
            connection.execute(
                """
                INSERT INTO network_events (
                    event_id, capture_session_id, observed_at,
                    transport_protocol, event_type, event_json
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    event["event_id"],
                    event["capture_session_id"],
                    event["observed_at"],
                    event["transport_protocol"],
                    event["event_type"],
                    json.dumps(event),
                ),
            )

    with sqlite3.connect(alerts_db) as connection:
        connection.execute("""
            CREATE TABLE security_alerts (
                alert_id TEXT PRIMARY KEY,
                severity TEXT NOT NULL,
                rule_id TEXT NOT NULL,
                detected_at TEXT NOT NULL,
                status TEXT NOT NULL,
                assigned_to TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                alert_json TEXT NOT NULL
            )
        """)

        alerts = [
            {
                "alert_id": "alert-1",
                "severity": "high",
                "rule_id": "TCP-001",
                "detected_at": "2026-12-31T10:00:00Z",
                "status": "new",
                "assigned_to": None,
            },
            {
                "alert_id": "alert-2",
                "severity": "low",
                "rule_id": "DNS-001",
                "detected_at": "2026-12-31T10:01:00Z",
                "status": "resolved",
                "assigned_to": "analyst-1",
            },
        ]

        for alert in alerts:
            connection.execute(
                """
                INSERT INTO security_alerts (
                    alert_id, severity, rule_id, detected_at,
                    status, assigned_to, created_at, updated_at,
                    alert_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert["alert_id"],
                    alert["severity"],
                    alert["rule_id"],
                    alert["detected_at"],
                    alert["status"],
                    alert["assigned_to"],
                    alert["detected_at"],
                    alert["detected_at"],
                    json.dumps(alert),
                ),
            )

    monkeypatch.setattr(config, "EVENTS_DB", events_db)
    monkeypatch.setattr(config, "ALERTS_DB", alerts_db)

    return events_db, alerts_db


def test_list_events_returns_all_events(client, databases):
    response = client.get("/api/events")

    assert response.status_code == 200
    assert response.json()["total"] == 3
    assert len(response.json()["events"]) == 3


def test_list_events_filters_by_protocol(client, databases):
    response = client.get(
        "/api/events",
        params={"transport_protocol": "TCP"},
    )

    data = response.json()

    assert response.status_code == 200
    assert data["total"] == 2
    assert all(
        event["transport_protocol"] == "TCP"
        for event in data["events"]
    )


def test_list_events_supports_pagination(client, databases):
    response = client.get(
        "/api/events",
        params={"limit": 1, "offset": 1},
    )

    data = response.json()

    assert response.status_code == 200
    assert data["total"] == 3
    assert len(data["events"]) == 1
    assert data["offset"] == 1


def test_list_alerts_returns_investigation_metadata(client, databases):
    response = client.get("/api/alerts")

    data = response.json()

    assert response.status_code == 200
    assert data["total"] == 2
    assert len(data["alerts"]) == 2
    assert "alert" in data["alerts"][0]
    assert "status" in data["alerts"][0]
    assert "assigned_to" in data["alerts"][0]


def test_list_alerts_filters_by_severity(client, databases):
    response = client.get(
        "/api/alerts",
        params={"severity": "high"},
    )

    data = response.json()

    assert response.status_code == 200
    assert data["total"] == 1
    assert data["alerts"][0]["alert"]["severity"] == "high"


def test_api_does_not_modify_databases(client, databases):
    events_db, alerts_db = databases

    client.get("/api/events")
    client.get("/api/alerts")

    with sqlite3.connect(events_db) as connection:
        event_count = connection.execute(
            "SELECT COUNT(*) FROM network_events"
        ).fetchone()[0]

    with sqlite3.connect(alerts_db) as connection:
        alert_count = connection.execute(
            "SELECT COUNT(*) FROM security_alerts"
        ).fetchone()[0]

    assert event_count == 3
    assert alert_count == 2


def test_missing_database_returns_service_unavailable(
    client,
    tmp_path,
    monkeypatch,
):
    monkeypatch.setattr(
        config,
        "EVENTS_DB",
        tmp_path / "missing.db",
    )

    response = client.get("/api/events")

    assert response.status_code == 503


def test_list_events_rejects_invalid_protocol(client, databases):
    response = client.get(
        "/api/events",
        params={"transport_protocol": "INVALID"},
    )

    assert response.status_code == 422


def test_list_alerts_rejects_invalid_severity(client, databases):
    response = client.get(
        "/api/alerts",
        params={"severity": "emergency"},
    )

    assert response.status_code == 422


def test_list_alerts_rejects_invalid_status(client, databases):
    response = client.get(
        "/api/alerts",
        params={"status": "unknown"},
    )

    assert response.status_code == 422


def test_list_events_rejects_invalid_session_uuid(client, databases):
    response = client.get(
        "/api/events",
        params={"capture_session_id": "not-a-uuid"},
    )

    assert response.status_code == 422


def test_list_events_rejects_invalid_timestamp(client, databases):
    response = client.get(
        "/api/events",
        params={"start_time": "not-a-timestamp"},
    )

    assert response.status_code == 422


def test_list_events_rejects_naive_timestamp(client, databases):
    response = client.get(
        "/api/events",
        params={"start_time": "2026-12-31T10:00:00"},
    )

    assert response.status_code == 422


def test_list_events_rejects_reversed_time_range(client, databases):
    response = client.get(
        "/api/events",
        params={
            "start_time": "2026-12-31T12:00:00Z",
            "end_time": "2026-12-31T10:00:00Z",
        },
    )

    assert response.status_code == 422


def test_list_alerts_rejects_reversed_time_range(client, databases):
    response = client.get(
        "/api/alerts",
        params={
            "detected_after": "2026-12-31T12:00:00Z",
            "detected_before": "2026-12-31T10:00:00Z",
        },
    )

    assert response.status_code == 422
