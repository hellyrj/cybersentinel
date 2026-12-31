
"""Tests for persistent security alert storage."""

import json
from uuid import uuid4

import pytest

from cybersentinel.blue_team.alerting.alert_manager import AlertManager
from cybersentinel.blue_team.alerting.alert_store import SQLiteAlertStore
from cybersentinel.blue_team.detection.models import DetectionFinding
from cybersentinel.shared.validation import DataValidationError


def make_alert():
    """Create a valid alert for testing."""

    finding = DetectionFinding(
        rule_id="DNS-001",
        rule_name="DNS Query Burst",
        severity="medium",
        description="Unusually high DNS query volume detected.",
        source_ip="192.168.1.10",
        event_ids=(str(uuid4()),),
        detected_at="2026-12-30T10:00:00Z",
        metadata={"query_count": 60, "threshold": 50},
    )

    return AlertManager().create_alert(finding)


class TestAlertStorage:
    def test_stores_valid_alert(self):
        with SQLiteAlertStore(":memory:") as store:
            alert = make_alert()

            assert store.store_alert(alert) is True

    def test_rejects_invalid_alert(self):
        with SQLiteAlertStore(":memory:") as store:
            with pytest.raises(DataValidationError):
                store.store_alert({"alert_id": str(uuid4())})

    def test_rejects_alert_with_invalid_severity(self):
        with SQLiteAlertStore(":memory:") as store:
            alert = make_alert()
            alert["severity"] = "urgent"

            with pytest.raises(DataValidationError):
                store.store_alert(alert)

    def test_prevents_duplicate_alert_ids(self):
        with SQLiteAlertStore(":memory:") as store:
            alert = make_alert()

            assert store.store_alert(alert) is True
            assert store.store_alert(alert) is False

    def test_duplicate_does_not_create_extra_history(self):
        with SQLiteAlertStore(":memory:") as store:
            alert = make_alert()

            store.store_alert(alert)
            store.store_alert(alert)

            history = store._connection.execute(
                """
                SELECT COUNT(*) AS total
                FROM alert_status_history
                WHERE alert_id = ?
                """,
                (alert["alert_id"],),
            ).fetchone()

            assert history["total"] == 1

    def test_stores_multiple_distinct_alerts(self):
        with SQLiteAlertStore(":memory:") as store:
            first = make_alert()
            second = make_alert()

            assert store.store_alert(first) is True
            assert store.store_alert(second) is True

    def test_count_of_alerts(self):
        with SQLiteAlertStore(":memory:") as store:
            assert store.count_alerts() == 0

            store.store_alert(make_alert())
            store.store_alert(make_alert())

            assert store.count_alerts() == 2

class TestAlertRetrieval:
    def test_retrieves_stored_alert(self):
        with SQLiteAlertStore(":memory:") as store:
            alert = make_alert()
            store.store_alert(alert)

            retrieved = store.get_alert(alert["alert_id"])

            assert retrieved is not None
            assert retrieved["alert"] == alert

    def test_returns_none_for_unknown_alert(self):
        with SQLiteAlertStore(":memory:") as store:
            assert store.get_alert(str(uuid4())) is None

    def test_returns_initial_workflow_metadata(self):
        with SQLiteAlertStore(":memory:") as store:
            alert = make_alert()
            store.store_alert(alert)

            retrieved = store.get_alert(alert["alert_id"])

            assert retrieved["status"] == "new"
            assert retrieved["assigned_to"] is None
            assert retrieved["created_at"] is not None
            assert retrieved["updated_at"] is not None

    def test_original_alert_json_is_preserved(self):
        with SQLiteAlertStore(":memory:") as store:
            alert = make_alert()
            store.store_alert(alert)

            row = store._connection.execute(
                """
                SELECT alert_json
                FROM security_alerts
                WHERE alert_id = ?
                """,
                (alert["alert_id"],),
            ).fetchone()

            assert json.loads(row["alert_json"]) == alert


class TestAlertPersistence:
    def test_alert_survives_database_reopening(self, tmp_path):
        database_path = tmp_path / "alerts.db"
        alert = make_alert()

        with SQLiteAlertStore(database_path) as store:
            assert store.store_alert(alert) is True

        with SQLiteAlertStore(database_path) as store:
            retrieved = store.get_alert(alert["alert_id"])

            assert retrieved is not None
            assert retrieved["alert"] == alert
            assert retrieved["status"] == "new"

    def test_database_creates_parent_directory(self, tmp_path):
        database_path = tmp_path / "nested" / "alerts.db"

        with SQLiteAlertStore(database_path):
            assert database_path.parent.exists()
            assert database_path.exists()


class TestAlertDatabaseInitialization:
    def test_creates_required_tables(self):
        with SQLiteAlertStore(":memory:") as store:
            rows = store._connection.execute(
                """
                SELECT name
                FROM sqlite_master
                WHERE type = 'table'
                """
            ).fetchall()

            table_names = {row["name"] for row in rows}

            assert {
                "security_alerts",
                "alert_notes",
                "alert_status_history",
            }.issubset(table_names)

    def test_enables_foreign_keys(self):
        with SQLiteAlertStore(":memory:") as store:
            enabled = store._connection.execute(
                "PRAGMA foreign_keys"
            ).fetchone()[0]

            assert enabled == 1

    def test_rejects_invalid_status_at_database_level(self):
        with SQLiteAlertStore(":memory:") as store:
            with pytest.raises(Exception):
                with store._connection:
                    store._connection.execute(
                        """
                        INSERT INTO security_alerts (
                            alert_id,
                            severity,
                            rule_id,
                            detected_at,
                            status,
                            alert_json
                        )
                        VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (
                            str(uuid4()),
                            "medium",
                            "DNS-001",
                            "2026-12-30T10:00:00Z",
                            "unknown",
                            "{}",
                        ),
                    )


class TestAlertStatusUpdates:
    def test_updates_alert_status(self):
        with SQLiteAlertStore(":memory:") as store:
            alert = make_alert()
            store.store_alert(alert)

            result = store.update_status(
                alert["alert_id"],
                "investigating",
                "analyst-01",
            )

            assert result is True
            assert (
                store.get_alert(alert["alert_id"])["status"]
                == "investigating"
            )

    def test_returns_false_when_status_is_unchanged(self):
        with SQLiteAlertStore(":memory:") as store:
            alert = make_alert()
            store.store_alert(alert)

            result = store.update_status(
                alert["alert_id"],
                "new",
                "analyst-01",
            )

            assert result is False

    def test_rejects_invalid_status(self):
        with SQLiteAlertStore(":memory:") as store:
            alert = make_alert()
            store.store_alert(alert)

            with pytest.raises(ValueError):
                store.update_status(
                    alert["alert_id"],
                    "unknown",
                    "analyst-01",
                )

    def test_rejects_empty_changed_by(self):
        with SQLiteAlertStore(":memory:") as store:
            alert = make_alert()
            store.store_alert(alert)

            with pytest.raises(ValueError):
                store.update_status(
                    alert["alert_id"],
                    "investigating",
                    " ",
                )

    def test_raises_when_alert_does_not_exist(self):
        with SQLiteAlertStore(":memory:") as store:
            with pytest.raises(LookupError):
                store.update_status(
                    str(uuid4()),
                    "investigating",
                    "analyst-01",
                )

    def test_records_status_change_in_history(self):
        with SQLiteAlertStore(":memory:") as store:
            alert = make_alert()
            store.store_alert(alert)

            store.update_status(
                alert["alert_id"],
                "investigating",
                "analyst-01",
            )

            history = store._connection.execute(
                """
                SELECT previous_status, new_status, changed_by
                FROM alert_status_history
                WHERE alert_id = ?
                ORDER BY history_id DESC
                LIMIT 1
                """,
                (alert["alert_id"],),
            ).fetchone()

            assert history["previous_status"] == "new"
            assert history["new_status"] == "investigating"
            assert history["changed_by"] == "analyst-01"


class TestAlertStatusHistory:
    def test_returns_initial_status_history(self):
        with SQLiteAlertStore(":memory:") as store:
            alert = make_alert()
            store.store_alert(alert)

            history = store.get_status_history(alert["alert_id"])

            assert len(history) == 1
            assert history[0]["previous_status"] is None
            assert history[0]["new_status"] == "new"
            assert history[0]["changed_by"] == "system"

    def test_returns_all_status_changes_in_order(self):
        with SQLiteAlertStore(":memory:") as store:
            alert = make_alert()
            store.store_alert(alert)

            store.update_status(
                alert["alert_id"],
                "investigating",
                "analyst-01",
            )
            store.update_status(
                alert["alert_id"],
                "resolved",
                "analyst-01",
            )

            history = store.get_status_history(alert["alert_id"])

            assert len(history) == 3
            assert [item["new_status"] for item in history] == [
                "new",
                "investigating",
                "resolved",
            ]

    def test_returns_empty_history_for_unknown_alert(self):
        with SQLiteAlertStore(":memory:") as store:
            assert store.get_status_history(str(uuid4())) == []


class TestAlertAssignment:
    def test_assigns_alert_to_analyst(self):
        with SQLiteAlertStore(":memory:") as store:
            alert = make_alert()
            store.store_alert(alert)

            result = store.assign_alert(
                alert["alert_id"],
                "analyst-01",
            )

            assert result is True
            assert (
                store.get_alert(alert["alert_id"])["assigned_to"]
                == "analyst-01"
            )

    def test_strips_whitespace_from_analyst_identifier(self):
        with SQLiteAlertStore(":memory:") as store:
            alert = make_alert()
            store.store_alert(alert)

            store.assign_alert(alert["alert_id"], " analyst-01 ")

            assert (
                store.get_alert(alert["alert_id"])["assigned_to"]
                == "analyst-01"
            )

    def test_unassigns_alert(self):
        with SQLiteAlertStore(":memory:") as store:
            alert = make_alert()
            store.store_alert(alert)
            store.assign_alert(alert["alert_id"], "analyst-01")

            store.assign_alert(alert["alert_id"], None)

            assert store.get_alert(alert["alert_id"])["assigned_to"] is None

    def test_rejects_empty_analyst_identifier(self):
        with SQLiteAlertStore(":memory:") as store:
            alert = make_alert()
            store.store_alert(alert)

            with pytest.raises(ValueError):
                store.assign_alert(alert["alert_id"], " ")

    def test_raises_when_alert_does_not_exist(self):
        with SQLiteAlertStore(":memory:") as store:
            with pytest.raises(LookupError):
                store.assign_alert(str(uuid4()), "analyst-01")


class TestAlertInvestigationNotes:
    def test_adds_note_to_alert(self):
        with SQLiteAlertStore(":memory:") as store:
            alert = make_alert()
            store.store_alert(alert)

            note_id = store.add_note(
                alert["alert_id"],
                "analyst-01",
                "Investigating unusual DNS activity.",
            )

            assert isinstance(note_id, int)
            assert note_id > 0

    def test_retrieves_added_note(self):
        with SQLiteAlertStore(":memory:") as store:
            alert = make_alert()
            store.store_alert(alert)

            store.add_note(
                alert["alert_id"],
                "analyst-01",
                "Suspicious DNS query volume observed.",
            )

            notes = store.get_notes(alert["alert_id"])

            assert len(notes) == 1
            assert notes[0]["author"] == "analyst-01"
            assert notes[0]["content"] == (
                "Suspicious DNS query volume observed."
            )

    def test_preserves_chronological_note_order(self):
        with SQLiteAlertStore(":memory:") as store:
            alert = make_alert()
            store.store_alert(alert)

            store.add_note(alert["alert_id"], "analyst-01", "First note.")
            store.add_note(alert["alert_id"], "analyst-02", "Second note.")

            notes = store.get_notes(alert["alert_id"])

            assert [note["content"] for note in notes] == [
                "First note.",
                "Second note.",
            ]

    def test_rejects_empty_author(self):
        with SQLiteAlertStore(":memory:") as store:
            alert = make_alert()
            store.store_alert(alert)

            with pytest.raises(ValueError):
                store.add_note(alert["alert_id"], " ", "Some note.")

    def test_rejects_empty_content(self):
        with SQLiteAlertStore(":memory:") as store:
            alert = make_alert()
            store.store_alert(alert)

            with pytest.raises(ValueError):
                store.add_note(alert["alert_id"], "analyst-01", " ")

    def test_rejects_notes_for_unknown_alert(self):
        with SQLiteAlertStore(":memory:") as store:
            with pytest.raises(LookupError):
                store.add_note(
                    str(uuid4()),
                    "analyst-01",
                    "This alert does not exist.",
                )

    def test_returns_empty_list_when_no_notes_exist(self):
        with SQLiteAlertStore(":memory:") as store:
            alert = make_alert()
            store.store_alert(alert)

            assert store.get_notes(alert["alert_id"]) == []

class TestAlertQuerying:
    def test_returns_all_alerts(self):
        with SQLiteAlertStore(":memory:") as store:
            store.store_alert(make_alert())
            store.store_alert(make_alert())

            assert len(store.query_alerts()) == 2

    def test_filters_by_severity(self):
        with SQLiteAlertStore(":memory:") as store:
            alert = make_alert()
            store.store_alert(alert)

            results = store.query_alerts(severity="medium")

            assert len(results) == 1
            assert results[0]["alert"]["severity"] == "medium"

            assert store.query_alerts(severity="critical") == []

    def test_filters_by_status(self):
        with SQLiteAlertStore(":memory:") as store:
            alert = make_alert()
            store.store_alert(alert)

            store.update_status(
                alert["alert_id"],
                "investigating",
                "analyst-01",
            )

            results = store.query_alerts(status="investigating")

            assert len(results) == 1
            assert results[0]["status"] == "investigating"

    def test_filters_by_rule_id(self):
        with SQLiteAlertStore(":memory:") as store:
            alert = make_alert()
            store.store_alert(alert)

            results = store.query_alerts(rule_id="DNS-001")

            assert len(results) == 1
            assert results[0]["alert"]["rule_id"] == "DNS-001"

    def test_filters_by_detection_date(self):
        with SQLiteAlertStore(":memory:") as store:
            alert = make_alert()
            store.store_alert(alert)

            results = store.query_alerts(
                detected_after="2026-12-30T09:00:00Z",
                detected_before="2026-12-30T11:00:00Z",
            )

            assert len(results) == 1

    def test_applies_limit_and_offset(self):
        with SQLiteAlertStore(":memory:") as store:
            for _ in range(3):
                store.store_alert(make_alert())

            results = store.query_alerts(limit=1, offset=1)

            assert len(results) == 1

    def test_rejects_invalid_filters(self):
        with SQLiteAlertStore(":memory:") as store:
            with pytest.raises(ValueError):
                store.query_alerts(severity="urgent")

            with pytest.raises(ValueError):
                store.query_alerts(status="unknown")

            with pytest.raises(ValueError):
                store.query_alerts(limit=0)

            with pytest.raises(ValueError):
                store.query_alerts(offset=-1)

    def test_rejects_invalid_date_range(self):
        with SQLiteAlertStore(":memory:") as store:
            with pytest.raises(ValueError):
                store.query_alerts(
                    detected_after="2026-12-31T00:00:00Z",
                    detected_before="2026-12-30T00:00:00Z",
                )