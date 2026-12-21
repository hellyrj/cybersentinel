
"""Semantic and cross-record integrity checks for CyberSentinel."""

from datetime import datetime
from math import isclose
from typing import Any


class DataIntegrityError(Exception):
    """Raised when records are structurally valid but logically inconsistent."""

    def __init__(self, errors: list[str]) -> None:
        self.errors = errors
        details = "\n".join(f"- {error}" for error in errors)
        super().__init__(f"Integrity validation failed:\n{details}")


def _parse_timestamp(value: str, field: str) -> datetime:
    """Parse an ISO 8601 UTC timestamp."""
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (TypeError, ValueError) as exc:
        raise DataIntegrityError([f"{field} is not a valid timestamp."]) from exc

    if parsed.utcoffset() is None:
        raise DataIntegrityError([f"{field} must include a timezone."])

    return parsed


def validate_simulation_integrity(simulation: dict[str, Any]) -> None:
    """Check the internal consistency of a simulation manifest."""
    errors: list[str] = []

    started_at = _parse_timestamp(simulation["started_at"], "started_at")
    ended_at = _parse_timestamp(simulation["ended_at"], "ended_at")

    if ended_at < started_at:
        errors.append("ended_at cannot be earlier than started_at.")

    statistics = simulation["statistics"]

    attempted = statistics["attempted_count"]
    successful = statistics["successful_send_count"]
    failed = statistics["failed_send_count"]

    if successful + failed != attempted:
        errors.append(
            "successful_send_count + failed_send_count "
            "must equal attempted_count."
        )

    if errors:
        raise DataIntegrityError(errors)


def validate_alert_integrity(
    alert: dict[str, Any],
    events: list[dict[str, Any]],
) -> None:
    """Ensure alert references and evidence match observed events."""
    errors: list[str] = []

    known_event_ids = {event["event_id"] for event in events}
    alert_event_ids = set(alert["event_ids"])

    missing_events = alert_event_ids - known_event_ids

    if missing_events:
        errors.append(
            f"Alert references unknown event IDs: {sorted(missing_events)}"
        )

    for index, evidence in enumerate(alert["evidence"]):
        evidence_event_ids = set(evidence["event_ids"])

        if not evidence_event_ids.issubset(alert_event_ids):
            errors.append(
                f"Evidence item {index} references events "
                "not included in the alert's event_ids."
            )

    if errors:
        raise DataIntegrityError(errors)


def validate_evaluation_integrity(
    evaluation: dict[str, Any],
    simulation: dict[str, Any],
    events: list[dict[str, Any]],
    alerts: list[dict[str, Any]],
) -> None:
    """
    Validate an evaluation against its simulation, observed events,
    and alerts.

    detected_count represents unique observed events associated
    with the alerts referenced by this evaluation.
    """
    errors: list[str] = []

    if evaluation["simulation_id"] != simulation["simulation_id"]:
        errors.append(
            "Evaluation simulation_id does not match the supplied simulation."
        )

    event_by_id = {event["event_id"]: event for event in events}
    alert_by_id = {alert["alert_id"]: alert for alert in alerts}

    observed = evaluation["observed_activity"]
    detection = evaluation["detection_result"]

    observed_event_ids = set(observed["event_ids"])
    supplied_event_ids = set(event_by_id)

    missing_observed = observed_event_ids - supplied_event_ids

    if missing_observed:
        errors.append(
            f"Evaluation references unknown observed events: "
            f"{sorted(missing_observed)}"
        )

    if observed["observed_count"] != len(observed_event_ids):
        errors.append(
            "observed_count must equal the number of unique event_ids."
        )

    evaluation_alert_ids = set(detection["alert_ids"])
    supplied_alert_ids = set(alert_by_id)

    missing_alerts = evaluation_alert_ids - supplied_alert_ids

    if missing_alerts:
        errors.append(
            f"Evaluation references unknown alerts: {sorted(missing_alerts)}"
        )

    detected_event_ids: set[str] = set()

    for alert_id in evaluation_alert_ids & supplied_alert_ids:
        alert = alert_by_id[alert_id]
        alert_event_ids = set(alert["event_ids"])

        if not alert_event_ids.issubset(observed_event_ids):
            errors.append(
                f"Alert {alert_id} references events not included "
                "in this evaluation's observed events."
            )

        detected_event_ids.update(
            alert_event_ids & observed_event_ids
        )

    detected_count = detection["detected_count"]

    if detected_count != len(detected_event_ids):
        errors.append(
            "detected_count must equal the number of unique observed "
            "events referenced by the evaluation's alerts."
        )

    if detected_count > observed["observed_count"]:
        errors.append("detected_count cannot exceed observed_count.")

    attempted_count = evaluation["attempted_activity"]["attempted_count"]
    observed_count = observed["observed_count"]

    expected_outcome = (
        "inconclusive"
        if evaluation["correlation_status"] == "inconclusive"
        else "detected"
        if detected_count > 0
        else "observed_not_detected"
        if observed_count > 0
        else "not_observed"
    )

    if detection["outcome"] != expected_outcome:
        errors.append(
            f"Outcome should be {expected_outcome!r} based on "
            "the evaluation's observed and detected activity."
        )

    metrics = evaluation.get("metrics")

    if metrics is not None:
        expected_observation_rate = (
            None
            if attempted_count == 0
            else observed_count / attempted_count
        )

        expected_detection_rate = (
            None
            if observed_count == 0
            else detected_count / observed_count
        )

        actual_observation_rate = metrics.get("observation_rate")
        actual_detection_rate = metrics.get("detection_rate")

        if not _rates_match(
            actual_observation_rate,
            expected_observation_rate,
        ):
            errors.append(
                "observation_rate does not match "
                "observed_count / attempted_count."
            )

        if not _rates_match(
            actual_detection_rate,
            expected_detection_rate,
        ):
            errors.append(
                "detection_rate does not match "
                "detected_count / observed_count."
            )

    if errors:
        raise DataIntegrityError(errors)


def _rates_match(
    actual: float | None,
    expected: float | None,
) -> bool:
    """Compare calculated rates while handling null and rounding."""
    if actual is None or expected is None:
        return actual is None and expected is None

    return isclose(actual, expected, rel_tol=1e-9, abs_tol=1e-9)
