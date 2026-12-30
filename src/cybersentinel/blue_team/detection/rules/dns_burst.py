
"""Detection rule for unusually high DNS query activity."""

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address

from cybersentinel.blue_team.detection.models import (
    DetectionContext,
    DetectionFinding,
)
from cybersentinel.blue_team.detection.rules.base import DetectionRule


class DNSBurstRule(DetectionRule):
    """Detect excessive DNS queries from a single source IP."""

    rule_id = "DNS-001"
    rule_name = "DNS Query Burst"
    severity = "medium"

    def __init__(
        self,
        threshold: int = 50,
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
            raise ValueError(
                "window_seconds must be a positive integer."
            )

        self.threshold = threshold
        self.window = timedelta(seconds=window_seconds)

    @staticmethod
    def _parse_timestamp(value: str) -> datetime:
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
        """Find sources exceeding the DNS query threshold."""

        if not isinstance(context, DetectionContext):
            raise TypeError("context must be a DetectionContext.")

        queries_by_source = defaultdict(list)
        seen_event_ids = set()

        for event in context.events:
            if not isinstance(event, dict):
                raise ValueError("Every network event must be a dictionary.")

            if event.get("event_type") != "dns_query":
                continue

            if event.get("application_protocol") != "DNS":
                raise ValueError("DNS query event must identify DNS.")

            event_id = event.get("event_id")

            if not isinstance(event_id, str) or not event_id:
                raise ValueError("DNS event must have a valid event_id.")

            # Ignore duplicate observations with the same event ID.
            if event_id in seen_event_ids:
                continue

            seen_event_ids.add(event_id)

            source = event.get("source")

            if not isinstance(source, dict):
                raise ValueError("DNS event must contain a source endpoint.")

            source_ip = source.get("ip")

            try:
                normalized_ip = str(ip_address(source_ip))
            except ValueError as exc:
                raise ValueError("DNS event contains an invalid source IP.") from exc

            timestamp = self._parse_timestamp(event.get("observed_at"))

            queries_by_source[normalized_ip].append(
                (timestamp, event_id)
            )

        findings = []

        for source_ip, observations in queries_by_source.items():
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
                            f"Detected {len(event_ids)} DNS queries "
                            f"from {source_ip} within "
                            f"{self.window.total_seconds():g} seconds."
                        ),
                        source_ip=source_ip,
                        event_ids=event_ids,
                        detected_at=(
                            context.analyzed_at.astimezone(timezone.utc)
                            .isoformat()
                            .replace("+00:00", "Z")
                        ),
                        metadata={
                            "query_count": len(event_ids),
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
