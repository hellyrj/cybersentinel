
"""Detection rule for unusually high HTTP request activity."""

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from typing import Any

from cybersentinel.blue_team.detection.models import (
    DetectionContext,
    DetectionFinding,
)
from cybersentinel.blue_team.detection.rules.base import DetectionRule


class HTTPRequestBurstRule(DetectionRule):
    """Detect excessive HTTP requests from a single source IP."""

    rule_id = "HTTP-001"
    rule_name = "HTTP Request Burst"
    severity = "medium"

    def __init__(
        self,
        threshold: int = 100,
        window_seconds: int = 10,
    ) -> None:
        if (
            isinstance(threshold, bool)
            or not isinstance(threshold, int)
            or threshold < 1
        ):
            raise ValueError("threshold must be a positive integer.")

        if (
            isinstance(window_seconds, bool)
            or not isinstance(window_seconds, int)
            or window_seconds < 1
        ):
            raise ValueError("window_seconds must be a positive integer.")

        self.threshold = threshold
        self.window = timedelta(seconds=window_seconds)

    @staticmethod
    def _parse_timestamp(value: Any) -> datetime:
        """Parse a timezone-aware ISO-8601 timestamp."""

        if not isinstance(value, str):
            raise ValueError("Event timestamp must be a string.")

        try:
            timestamp = datetime.fromisoformat(
                value.replace("Z", "+00:00")
            )
        except ValueError as exc:
            raise ValueError("Invalid event timestamp.") from exc

        if timestamp.tzinfo is None or timestamp.utcoffset() is None:
            raise ValueError("Event timestamp must include a timezone.")

        return timestamp.astimezone(timezone.utc)

    def detect(
        self,
        context: DetectionContext,
    ) -> list[DetectionFinding]:
        """Find sources exceeding the HTTP request threshold."""

        if not isinstance(context, DetectionContext):
            raise TypeError("context must be a DetectionContext.")

        if not isinstance(context.analyzed_at, datetime):
            raise ValueError("context.analyzed_at must be a datetime.")

        if (
            context.analyzed_at.tzinfo is None
            or context.analyzed_at.utcoffset() is None
        ):
            raise ValueError(
                "context.analyzed_at must be timezone-aware."
            )

        analyzed_at = context.analyzed_at.astimezone(timezone.utc)

        requests_by_source = defaultdict(list)
        seen_event_ids = set()

        for event in context.events:
            if not isinstance(event, dict):
                raise ValueError(
                    "Every network event must be a dictionary."
                )

            # Only HTTP request events are relevant.
            if (
                event.get("event_type") != "http_request"
                or event.get("application_protocol") != "HTTP"
            ):
                continue

            event_id = event.get("event_id")

            if not isinstance(event_id, str) or not event_id:
                raise ValueError(
                    "HTTP request event must have a valid event_id."
                )

            # Ignore duplicate observations.
            if event_id in seen_event_ids:
                continue

            seen_event_ids.add(event_id)

            source = event.get("source")

            if not isinstance(source, dict):
                raise ValueError(
                    "HTTP request event must contain a source endpoint."
                )

            try:
                source_ip = str(ip_address(source.get("ip")))
            except ValueError as exc:
                raise ValueError(
                    "HTTP request event contains an invalid source IP."
                ) from exc

            metadata = event.get("protocol_metadata")

            if not isinstance(metadata, dict):
                raise ValueError(
                    "HTTP request event must contain protocol metadata."
                )

            method = metadata.get("http_method")

            if not isinstance(method, str) or not method.strip():
                raise ValueError(
                    "HTTP request event must contain a valid HTTP method."
                )

            timestamp = self._parse_timestamp(
                event.get("observed_at")
            )

            requests_by_source[source_ip].append(
                (timestamp, event_id)
            )

        findings = []

        for source_ip, observations in requests_by_source.items():
            observations.sort(key=lambda item: item[0])

            left = 0

            for right, (current_time, _) in enumerate(observations):
                while (
                    current_time - observations[left][0]
                    > self.window
                ):
                    left += 1

                window_observations = observations[left:right + 1]

                if len(window_observations) < self.threshold:
                    continue

                event_ids = tuple(
                    event_id
                    for _, event_id in window_observations
                )

                findings.append(
                    DetectionFinding(
                        rule_id=self.rule_id,
                        rule_name=self.rule_name,
                        severity=self.severity,
                        description=(
                            f"Detected {len(event_ids)} HTTP requests "
                            f"from {source_ip} within "
                            f"{self.window.total_seconds():g} seconds."
                        ),
                        source_ip=source_ip,
                        event_ids=event_ids,
                        detected_at=(
                            analyzed_at.isoformat()
                            .replace("+00:00", "Z")
                        ),
                        metadata={
                            "request_count": len(event_ids),
                            "threshold": self.threshold,
                            "window_seconds": (
                                self.window.total_seconds()
                            ),
                        },
                    )
                )

                # One finding per source for this analysis.
                break

        return findings
