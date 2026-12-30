"""Detection rule for unusually high TCP connection initiation activity."""

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from math import isfinite
from typing import Any

from cybersentinel.blue_team.detection.models import (
    DetectionContext,
    DetectionFinding,
)
from cybersentinel.blue_team.detection.rules.base import DetectionRule


class TCPConnectionBurstRule(DetectionRule):
    """Detect excessive TCP connection attempts from a single source IP."""

    rule_id = "TCP-001"
    rule_name = "TCP SYN Connection Burst"
    severity = "medium"

    def __init__(
        self,
        threshold: int = 20,
        window_seconds: int = 10,
        retransmission_suppression_seconds: int = 5,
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

        if (
            isinstance(retransmission_suppression_seconds, bool)
            or not isinstance(retransmission_suppression_seconds, int)
            or retransmission_suppression_seconds < 1
        ):
            raise ValueError(
                "retransmission_suppression_seconds must be "
                "a positive integer."
            )

        self.threshold = threshold
        self.window = timedelta(seconds=window_seconds)
        self.retransmission_suppression = timedelta(
            seconds=retransmission_suppression_seconds
        )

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

    @staticmethod
    def _parse_port(value: Any) -> int:
        """Validate a TCP endpoint port."""

        if (
            isinstance(value, bool)
            or not isinstance(value, int)
            or not 1 <= value <= 65535
        ):
            raise ValueError("TCP SYN event must contain a valid port.")

        return value

    def detect(
        self,
        context: DetectionContext,
    ) -> list[DetectionFinding]:
        """Find sources initiating too many TCP connections."""

        if not isinstance(context, DetectionContext):
            raise TypeError("context must be a DetectionContext.")

        if (
            context.analyzed_at.tzinfo is None
            or context.analyzed_at.utcoffset() is None
        ):
            raise ValueError("context.analyzed_at must be timezone-aware.")

        analyzed_at = context.analyzed_at.astimezone(timezone.utc)

        # First collect candidate SYN packets.
        candidates = defaultdict(list)
        seen_event_ids = set()

        for event in context.events:
            if not isinstance(event, dict):
                raise ValueError("Every network event must be a dictionary.")

            if (
                event.get("event_type") != "tcp_packet"
                or event.get("transport_protocol") != "TCP"
            ):
                continue

            metadata = event.get("protocol_metadata")

            if not isinstance(metadata, dict):
                continue

            flags = metadata.get("tcp_flags", [])

            if not isinstance(flags, list):
                raise ValueError("TCP flags must be a list.")

            # An initial connection attempt has SYN without ACK.
            if "SYN" not in flags or "ACK" in flags:
                continue

            event_id = event.get("event_id")

            if not isinstance(event_id, str) or not event_id:
                raise ValueError("TCP SYN event must have a valid event_id.")

            if event_id in seen_event_ids:
                continue

            seen_event_ids.add(event_id)

            source = event.get("source")
            destination = event.get("destination")

            if not isinstance(source, dict):
                raise ValueError("TCP SYN event must contain a source.")

            if not isinstance(destination, dict):
                raise ValueError("TCP SYN event must contain a destination.")

            try:
                source_ip = str(ip_address(source.get("ip")))
                destination_ip = str(ip_address(destination.get("ip")))
            except ValueError as exc:
                raise ValueError(
                    "TCP SYN event contains an invalid IP address."
                ) from exc

            source_port = self._parse_port(source.get("port"))
            destination_port = self._parse_port(destination.get("port"))

            timestamp = self._parse_timestamp(event.get("observed_at"))

            # A four-tuple identifies the observed TCP connection direction.
            connection_key = (
                source_ip,
                source_port,
                destination_ip,
                destination_port,
            )

            candidates[connection_key].append((timestamp, event_id))

        # Then suppress likely retransmissions.
        attempts_by_source = defaultdict(list)

        for connection_key, observations in candidates.items():
            source_ip = connection_key[0]
            observations.sort(key=lambda item: item[0])

            last_counted_attempt = None

            for timestamp, event_id in observations:
                if (
                    last_counted_attempt is not None
                    and timestamp - last_counted_attempt
                    < self.retransmission_suppression
                ):
                    continue

                attempts_by_source[source_ip].append(
                    (timestamp, event_id)
                )
                last_counted_attempt = timestamp

        # Finally, detect sources exceeding the threshold.
        findings = []

        for source_ip, observations in attempts_by_source.items():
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
                            f"Detected {len(event_ids)} TCP connection "
                            f"attempts from {source_ip} within "
                            f"{self.window.total_seconds():g} seconds."
                        ),
                        source_ip=source_ip,
                        event_ids=event_ids,
                        detected_at=(
                            analyzed_at.isoformat().replace("+00:00", "Z")
                        ),
                        metadata={
                            "attempt_count": len(event_ids),
                            "threshold": self.threshold,
                            "window_seconds": self.window.total_seconds(),
                            "retransmission_suppression_seconds": (
                                self.retransmission_suppression.total_seconds()
                            ),
                        },
                    )
                )

                # One finding per source for this analysis.
                break

        return findings