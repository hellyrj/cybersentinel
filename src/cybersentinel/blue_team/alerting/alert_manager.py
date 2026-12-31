
"""Converts detection findings into validated security alerts."""

import hashlib
import json
from collections.abc import Mapping, Sequence
from copy import deepcopy
from ipaddress import ip_address
from uuid import UUID, uuid4

from cybersentinel.blue_team.detection.models import DetectionFinding
from cybersentinel.shared.validation import validate_record


class AlertManager:
    """Creates, validates, and deduplicates security alerts."""

    RULE_VERSION = "1.0.0"

    def __init__(self) -> None:
        self._alerts: dict[str, dict] = {}
        self._fingerprints: dict[tuple, str] = {}

    @staticmethod
    def _validate_event_ids(event_ids: Sequence[str]) -> list[str]:
        """Validate event IDs and return canonical UUID strings."""

        if (
            not isinstance(event_ids, Sequence)
            or isinstance(event_ids, (str, bytes))
        ):
            raise ValueError("Event IDs must be a sequence of UUID strings.")

        if not event_ids:
            raise ValueError("A finding must reference at least one event.")

        normalized_ids = []

        for event_id in event_ids:
            if not isinstance(event_id, str):
                raise ValueError("Event IDs must be strings.")

            try:
                normalized_ids.append(str(UUID(event_id)))
            except ValueError as exc:
                raise ValueError(f"Invalid event UUID: {event_id}") from exc

        if len(normalized_ids) != len(set(normalized_ids)):
            raise ValueError("Finding contains duplicate event IDs.")

        return normalized_ids

    @staticmethod
    def _validate_source_ip(source_ip: str) -> str:
        """Validate and normalize an IP address."""

        if not isinstance(source_ip, str) or not source_ip:
            raise ValueError("Finding must contain a source IP.")

        try:
            return str(ip_address(source_ip))
        except ValueError as exc:
            raise ValueError(
                f"Invalid source IP address: {source_ip}"
            ) from exc

    @staticmethod
    def _fingerprint(
        finding: DetectionFinding,
        source_ip: str,
        event_ids: list[str],
    ) -> tuple:
        """Build an identity for an identical detection finding."""

        return (
            finding.rule_id,
            source_ip,
            tuple(sorted(event_ids)),
        )

    @classmethod
    def fingerprint_for(cls, finding: DetectionFinding) -> str:
        """
        Generate a deterministic SHA-256 fingerprint for a finding.

        The same rule, source IP, and event IDs always produce
        the same fingerprint, regardless of alert UUID.
        """

        if not isinstance(finding, DetectionFinding):
            raise TypeError("finding must be a DetectionFinding.")

        if not isinstance(finding.rule_id, str) or not finding.rule_id:
            raise ValueError("Finding must contain a valid rule ID.")

        event_ids = cls._validate_event_ids(finding.event_ids)
        source_ip = cls._validate_source_ip(finding.source_ip)

        identity = {
            "rule_id": finding.rule_id,
            "source_ip": source_ip,
            "event_ids": sorted(event_ids),
        }

        canonical_data = json.dumps(
            identity,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")

        return hashlib.sha256(canonical_data).hexdigest()

    def create_alert(self, finding: DetectionFinding) -> dict | None:
        """
        Convert a detection finding into a validated alert.

        Returns None when an identical finding was already processed.
        """

        if not isinstance(finding, DetectionFinding):
            raise TypeError("finding must be a DetectionFinding.")

        if not isinstance(finding.rule_id, str) or not finding.rule_id:
            raise ValueError("Finding must contain a valid rule ID.")

        if not isinstance(finding.rule_name, str) or not finding.rule_name:
            raise ValueError("Finding must contain a rule name.")

        if not isinstance(finding.description, str) or not finding.description:
            raise ValueError("Finding description cannot be empty.")

        if finding.severity not in {"low", "medium", "high", "critical"}:
            raise ValueError("Finding contains an invalid severity.")

        if not isinstance(finding.metadata, Mapping):
            raise ValueError("Finding metadata must be a mapping.")

        event_ids = self._validate_event_ids(finding.event_ids)
        source_ip = self._validate_source_ip(finding.source_ip)

        fingerprint = self._fingerprint(finding, source_ip, event_ids)

        if fingerprint in self._fingerprints:
            return None

        evidence = {
            "description": f"Suspicious activity originated from {source_ip}.",
            "event_ids": event_ids,
            "observed_value": finding.metadata.get(
                "query_count",
                finding.metadata.get("attempt_count"),
            ),
            "expected_value": finding.metadata.get("threshold"),
        }

        evidence = {
            key: value
            for key, value in evidence.items()
            if value is not None
        }

        alert = {
            "schema_version": "1.0",
            "alert_id": str(uuid4()),
            "rule_id": finding.rule_id,
            "rule_version": self.RULE_VERSION,
            "severity": finding.severity,
            "title": finding.rule_name,
            "description": finding.description,
            "detected_at": finding.detected_at,
            "event_ids": event_ids,
            "evidence": [evidence],
        }

        validate_record("alert", alert)

        self._alerts[alert["alert_id"]] = alert
        self._fingerprints[fingerprint] = alert["alert_id"]

        return deepcopy(alert)

    def create_alerts(
        self,
        findings: Sequence[DetectionFinding],
    ) -> list[dict]:
        """Convert multiple findings into alerts."""

        alerts = []

        for finding in findings:
            alert = self.create_alert(finding)

            if alert is not None:
                alerts.append(alert)

        return alerts

    def get_alert(self, alert_id: str) -> dict | None:
        """Retrieve an alert by its ID."""

        alert = self._alerts.get(alert_id)
        return deepcopy(alert) if alert is not None else None

    def get_alerts(self) -> list[dict]:
        """Return all alerts created by this manager."""

        return deepcopy(list(self._alerts.values()))

    def alert_count(self) -> int:
        """Return the number of alerts created."""

        return len(self._alerts)
