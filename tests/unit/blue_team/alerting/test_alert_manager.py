
"""Tests for the Blue Team AlertManager."""

from uuid import UUID, uuid4

import pytest

from cybersentinel.blue_team.alerting.alert_manager import AlertManager
from cybersentinel.blue_team.detection.models import DetectionFinding
from cybersentinel.shared.validation import DataValidationError


def make_finding(
    *,
    event_ids=None,
    rule_id="DNS-001",
    rule_name="DNS Query Burst",
    severity="medium",
    description="Unusually high DNS query volume detected.",
    source_ip="192.168.1.10",
    detected_at="2026-12-30T10:00:00Z",
    metadata=None,
):
    """Create a valid detection finding for testing."""

    if event_ids is None:
        event_ids = (str(uuid4()),)

    if metadata is None:
        metadata = {
            "query_count": 60,
            "threshold": 50,
            "window_seconds": 10,
        }

    return DetectionFinding(
        rule_id=rule_id,
        rule_name=rule_name,
        severity=severity,
        description=description,
        source_ip=source_ip,
        event_ids=tuple(event_ids),
        detected_at=detected_at,
        metadata=metadata,
    )


class TestAlertCreation:
    def test_creates_valid_alert(self):
        manager = AlertManager()
        finding = make_finding()

        alert = manager.create_alert(finding)

        assert alert is not None
        assert alert["schema_version"] == "1.0"
        assert alert["rule_id"] == finding.rule_id
        assert alert["rule_version"] == "1.0.0"
        assert alert["severity"] == finding.severity
        assert alert["title"] == finding.rule_name
        assert alert["description"] == finding.description
        assert alert["detected_at"] == finding.detected_at

    def test_generates_valid_alert_uuid(self):
        alert = AlertManager().create_alert(make_finding())

        assert alert is not None
        assert str(UUID(alert["alert_id"])) == alert["alert_id"]

    def test_includes_event_ids(self):
        event_ids = (str(uuid4()), str(uuid4()))
        alert = AlertManager().create_alert(
            make_finding(event_ids=event_ids)
        )

        assert alert is not None
        assert alert["event_ids"] == list(event_ids)

    def test_creates_evidence_from_finding_metadata(self):
        alert = AlertManager().create_alert(make_finding())

        assert alert is not None
        assert alert["evidence"] == [
            {
                "description": (
                    "Suspicious activity originated from 192.168.1.10."
                ),
                "event_ids": alert["event_ids"],
                "observed_value": 60,
                "expected_value": 50,
            }
        ]

    def test_uses_attempt_count_when_query_count_is_missing(self):
        finding = make_finding(
            metadata={"attempt_count": 25, "threshold": 20}
        )

        alert = AlertManager().create_alert(finding)

        assert alert is not None
        assert alert["evidence"][0]["observed_value"] == 25

    def test_omits_unavailable_optional_evidence_values(self):
        finding = make_finding(metadata={})

        alert = AlertManager().create_alert(finding)

        assert alert is not None
        assert "observed_value" not in alert["evidence"][0]
        assert "expected_value" not in alert["evidence"][0]

    def test_normalizes_source_ip(self):
        finding = make_finding(source_ip="192.168.001.010")

        # This representation is invalid IPv4, so it must be rejected.
        with pytest.raises(ValueError, match="Invalid source IP"):
            AlertManager().create_alert(finding)


class TestAlertDeduplication:
    def test_suppresses_identical_finding(self):
        manager = AlertManager()
        event_ids = (str(uuid4()),)
        finding = make_finding(event_ids=event_ids)

        first = manager.create_alert(finding)
        second = manager.create_alert(finding)

        assert first is not None
        assert second is None
        assert manager.alert_count() == 1

    def test_allows_finding_with_different_event_ids(self):
        manager = AlertManager()

        first = manager.create_alert(make_finding())
        second = manager.create_alert(make_finding())

        assert first is not None
        assert second is not None
        assert first["alert_id"] != second["alert_id"]
        assert manager.alert_count() == 2

    def test_deduplicates_event_ids_regardless_of_order(self):
        manager = AlertManager()
        first_id = str(uuid4())
        second_id = str(uuid4())

        first = manager.create_alert(
            make_finding(event_ids=(first_id, second_id))
        )
        second = manager.create_alert(
            make_finding(event_ids=(second_id, first_id))
        )

        assert first is not None
        assert second is None

    def test_deduplicates_uuid_case_variations(self):
        manager = AlertManager()
        event_id = str(uuid4())

        first = manager.create_alert(
            make_finding(event_ids=(event_id.lower(),))
        )
        second = manager.create_alert(
            make_finding(event_ids=(event_id.upper(),))
        )

        assert first is not None
        assert second is None


class TestAlertValidation:
    def test_rejects_non_finding_input(self):
        with pytest.raises(TypeError):
            AlertManager().create_alert({"rule_id": "DNS-001"})

    def test_rejects_empty_event_ids(self):
        with pytest.raises(ValueError, match="at least one event"):
            AlertManager().create_alert(make_finding(event_ids=()))

    def test_rejects_invalid_event_uuid(self):
        with pytest.raises(ValueError, match="Invalid event UUID"):
            AlertManager().create_alert(
                make_finding(event_ids=("not-a-uuid",))
            )

    def test_rejects_duplicate_event_ids(self):
        event_id = str(uuid4())

        with pytest.raises(ValueError, match="duplicate event IDs"):
            AlertManager().create_alert(
                make_finding(event_ids=(event_id, event_id))
            )

    def test_rejects_invalid_severity(self):
        with pytest.raises(ValueError, match="invalid severity"):
            AlertManager().create_alert(make_finding(severity="urgent"))

    def test_rejects_invalid_source_ip(self):
        with pytest.raises(ValueError, match="Invalid source IP"):
            AlertManager().create_alert(
                make_finding(source_ip="not-an-ip")
            )

    def test_rejects_invalid_metadata(self):
      finding = make_finding()
      invalid_finding = DetectionFinding(
          rule_id=finding.rule_id,
          rule_name=finding.rule_name,
          severity=finding.severity,
          description=finding.description,
          source_ip=finding.source_ip,
          event_ids=finding.event_ids,
          detected_at=finding.detected_at,
          metadata=None,
     )

      with pytest.raises(ValueError, match="metadata must be a mapping"):
        AlertManager().create_alert(invalid_finding)
    def test_schema_rejects_invalid_rule_id(self):
        with pytest.raises(DataValidationError):
            AlertManager().create_alert(
                make_finding(rule_id="invalid")
            )

    def test_schema_rejects_invalid_timestamp(self):
        with pytest.raises(DataValidationError):
            AlertManager().create_alert(
                make_finding(detected_at="not-a-timestamp")
            )


class TestAlertRetrieval:
    def test_get_alert_returns_created_alert(self):
        manager = AlertManager()
        alert = manager.create_alert(make_finding())

        assert alert is not None
        assert manager.get_alert(alert["alert_id"]) == alert

    def test_get_alert_returns_none_for_unknown_id(self):
        assert AlertManager().get_alert(str(uuid4())) is None

    def test_get_alerts_returns_all_created_alerts(self):
        manager = AlertManager()

        manager.create_alert(make_finding())
        manager.create_alert(make_finding())

        assert len(manager.get_alerts()) == 2

    def test_alert_count_tracks_created_alerts(self):
        manager = AlertManager()

        assert manager.alert_count() == 0

        manager.create_alert(make_finding())

        assert manager.alert_count() == 1

    def test_get_alert_does_not_expose_internal_state(self):
        manager = AlertManager()
        alert = manager.create_alert(make_finding())

        assert alert is not None

        retrieved = manager.get_alert(alert["alert_id"])
        assert retrieved is not None

        retrieved["severity"] = "critical"

        assert manager.get_alert(alert["alert_id"])["severity"] == "medium"

    def test_get_alerts_does_not_expose_internal_state(self):
        manager = AlertManager()
        manager.create_alert(make_finding())

        retrieved = manager.get_alerts()
        retrieved[0]["severity"] = "critical"

        assert manager.get_alerts()[0]["severity"] == "medium"


class TestMultipleAlertCreation:
    def test_create_alerts_processes_multiple_findings(self):
        manager = AlertManager()
        findings = [make_finding(), make_finding(), make_finding()]

        alerts = manager.create_alerts(findings)

        assert len(alerts) == 3
        assert manager.alert_count() == 3

    def test_create_alerts_suppresses_duplicates(self):
        manager = AlertManager()
        event_id = str(uuid4())
        findings = [
            make_finding(event_ids=(event_id,)),
            make_finding(event_ids=(event_id,)),
            make_finding(),
        ]

        alerts = manager.create_alerts(findings)

        assert len(alerts) == 2
        assert manager.alert_count() == 2

    def test_create_alerts_returns_empty_list_for_empty_input(self):
        assert AlertManager().create_alerts([]) == []
