"""Evaluate Red Team activity against independent Blue Team observations."""

from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from cybersentinel.purple_team.correlator import (
    CorrelationError,
    SimulationCorrelator,
)
from cybersentinel.shared.integrity import (
    DataIntegrityError,
    validate_evaluation_integrity,
)
from cybersentinel.shared.validation import (
    DataValidationError,
    validate_record,
)


class EvaluationError(ValueError):
    """Raised when a Purple Team evaluation cannot be completed."""


class EvaluationEngine:
    """Measure observation and detection coverage for a simulation."""

    def __init__(
        self,
        correlator: SimulationCorrelator | None = None,
    ) -> None:
        self.correlator = correlator or SimulationCorrelator()

        if not isinstance(self.correlator, SimulationCorrelator):
            raise TypeError(
                "correlator must be a SimulationCorrelator."
            )

    @staticmethod
    def _timestamp(value: datetime | None) -> str:
        """Produce a UTC ISO-8601 timestamp ending in Z."""

        if value is None:
            value = datetime.now(timezone.utc)

        if not isinstance(value, datetime):
            raise EvaluationError(
                "evaluated_at must be a datetime or None."
            )

        if value.tzinfo is None or value.utcoffset() is None:
            raise EvaluationError(
                "evaluated_at must be timezone-aware."
            )

        return (
            value.astimezone(timezone.utc)
            .isoformat()
            .replace("+00:00", "Z")
        )

    @staticmethod
    def _validate_alerts(
        alerts: Sequence[Mapping[str, Any]],
    ) -> list[dict[str, Any]]:
        """Validate alerts and reject duplicate alert identifiers."""

        if isinstance(alerts, (str, bytes)) or not isinstance(
            alerts, Sequence
        ):
            raise EvaluationError(
                "Alerts must be a sequence of alert mappings."
            )

        normalized_alerts = []
        seen_alert_ids = set()

        for index, alert in enumerate(alerts):
            if not isinstance(alert, Mapping):
                raise EvaluationError(
                    f"Alert at index {index} must be a mapping."
                )

            normalized = dict(alert)

            try:
                validate_record("alert", normalized)
            except DataValidationError as exc:
                raise EvaluationError(
                    f"Invalid alert at index {index}: {exc}"
                ) from exc

            alert_id = normalized["alert_id"]

            if alert_id in seen_alert_ids:
                raise EvaluationError(
                    f"Duplicate alert ID: {alert_id}"
                )

            seen_alert_ids.add(alert_id)
            normalized_alerts.append(normalized)

        return normalized_alerts

    @staticmethod
    def _correlation_status(
        simulation_status: str,
        attempted_count: int,
        observed_count: int,
    ) -> str:
        """Determine how much of a completed simulation was observed."""

        if simulation_status != "completed" or attempted_count == 0:
            return "inconclusive"

        if observed_count > attempted_count:
            raise EvaluationError(
                "More operations were correlated than the simulation "
                "reports attempting. Attribution is ambiguous."
            )

        if observed_count == 0:
            return "unmatched"

        if observed_count == attempted_count:
            return "matched"

        return "partial"

    def evaluate(
        self,
        simulation: Mapping[str, Any],
        events: Sequence[Mapping[str, Any]],
        alerts: Sequence[Mapping[str, Any]],
        evaluated_at: datetime | None = None,
    ) -> dict[str, Any]:
        """
        Evaluate one simulation against independently observed events.

        Alerts are relevant only when their event IDs overlap with
        correlated events. Only overlapping event IDs contribute
        to the detection count.
        """

        if not isinstance(simulation, Mapping):
            raise EvaluationError(
                "Simulation must be a mapping."
            )

        if isinstance(events, (str, bytes)) or not isinstance(
            events, Sequence
        ):
            raise EvaluationError(
                "Events must be a sequence of event mappings."
            )

        try:
            normalized_simulation = dict(simulation)
            validate_record("simulation", normalized_simulation)
        except DataValidationError as exc:
            raise EvaluationError(
                f"Invalid simulation manifest: {exc}"
            ) from exc

        normalized_alerts = self._validate_alerts(alerts)

        try:
            correlation = self.correlator.correlate(
                normalized_simulation,
                events,
            )
        except CorrelationError as exc:
            raise EvaluationError(
                f"Could not correlate simulation: {exc}"
            ) from exc

        matched_events = list(correlation.matched_events)
        observed_event_ids = set(correlation.event_ids)

        attempted_count = normalized_simulation[
            "statistics"
        ]["attempted_count"]

        observed_count = correlation.observed_count

        correlation_status = self._correlation_status(
            normalized_simulation["status"],
            attempted_count,
            observed_count,
        )

        # Associate alerts with this simulation using only shared
        # event IDs. An alert may also contain unrelated event IDs.
        relevant_alert_ids = []
        integrity_alerts = []
        detected_event_ids = set()

        for alert in normalized_alerts:
            overlapping_ids = (
                set(alert["event_ids"]) & observed_event_ids
            )

            if not overlapping_ids:
                continue

            relevant_alert_ids.append(alert["alert_id"])
            detected_event_ids.update(overlapping_ids)

            # Integrity validation must see only the evidence
            # associated with this evaluation.
            integrity_alerts.append(
                {
                    "alert_id": alert["alert_id"],
                    "event_ids": sorted(overlapping_ids),
                }
            )

        detected_count = len(detected_event_ids)

        if correlation_status == "inconclusive":
            outcome = "inconclusive"
        elif detected_count > 0:
            outcome = "detected"
        elif observed_count > 0:
            outcome = "observed_not_detected"
        else:
            outcome = "not_observed"

        observation_rate = (
            None
            if attempted_count == 0
            else observed_count / attempted_count
        )

        detection_rate = (
            None
            if observed_count == 0
            else detected_count / observed_count
        )

        limitations = [
            (
                "Correlation is heuristic: the simulation manifest "
                "does not identify the Red Team source IP or source "
                "ports. Matching uses target, protocol, event type, "
                "time window, and observed source socket."
            ),
            (
                "Detection rate measures unique correlated events "
                "referenced by relevant alerts. It does not measure "
                "the number of alerts or detection-rule accuracy."
            ),
        ]

        if correlation_status == "inconclusive":
            limitations.append(
                "The simulation was incomplete or reported no "
                "attempted operations. Observation and detection "
                "results cannot establish complete coverage."
            )

        evaluation = {
            "schema_version": "1.0",
            "evaluation_id": str(uuid4()),
            "simulation_id": normalized_simulation["simulation_id"],
            "evaluated_at": self._timestamp(evaluated_at),
            "correlation_status": correlation_status,
            "attempted_activity": {
                "attempted_count": attempted_count,
                "protocol": normalized_simulation["protocol"],
            },
            "observed_activity": {
                "observed_count": observed_count,
                "event_ids": sorted(observed_event_ids),
            },
            "detection_result": {
                "outcome": outcome,
                "detected_count": detected_count,
                "alert_ids": sorted(relevant_alert_ids),
            },
            "metrics": {
                "observation_rate": observation_rate,
                "detection_rate": detection_rate,
            },
            "limitations": limitations,
        }

        try:
            validate_record("evaluation", evaluation)

            validate_evaluation_integrity(
                evaluation=evaluation,
                simulation=normalized_simulation,
                events=matched_events,
                alerts=integrity_alerts,
            )
        except (DataValidationError, DataIntegrityError) as exc:
            raise EvaluationError(
                f"Generated evaluation failed validation: {exc}"
            ) from exc

        return evaluation