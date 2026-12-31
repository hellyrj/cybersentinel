
"""Correlate Red Team simulations with independently observed network events."""

from dataclasses import dataclass
from datetime import datetime
from ipaddress import ip_address
from typing import Any, Mapping, Sequence

from cybersentinel.shared.validation import (
    DataValidationError,
    validate_record,
)


class CorrelationError(ValueError):
    """Raised when simulation-to-event correlation cannot be performed."""


@dataclass(frozen=True, slots=True)
class CorrelationResult:
    """Observed network events associated with one simulation."""

    simulation_id: str
    matched_events: tuple[dict[str, Any], ...]

    @property
    def observed_count(self) -> int:
        """Return the number of distinct observed operations."""

        return len(self.matched_events)

    @property
    def event_ids(self) -> tuple[str, ...]:
        """Return the IDs of representative observed events."""

        return tuple(
            event["event_id"] for event in self.matched_events
        )


class SimulationCorrelator:
    """Match simulation activity against independently observed events."""

    @staticmethod
    def _parse_timestamp(value: str, field: str) -> datetime:
        """Parse an ISO-8601 timestamp containing a timezone."""

        if not isinstance(value, str):
            raise CorrelationError(
                f"{field} must be a timestamp string."
            )

        try:
            parsed = datetime.fromisoformat(
                value.replace("Z", "+00:00")
            )
        except ValueError as exc:
            raise CorrelationError(
                f"{field} is not a valid ISO-8601 timestamp."
            ) from exc

        if parsed.utcoffset() is None:
            raise CorrelationError(
                f"{field} must include a timezone."
            )

        return parsed

    @staticmethod
    def _matches_protocol(
        simulation_protocol: str,
        event: Mapping[str, Any],
    ) -> bool:
        """Check whether an event represents the simulated activity."""

        if simulation_protocol == "TCP":
            metadata = event.get("protocol_metadata", {})
            flags = metadata.get("tcp_flags", [])

            return (
                event["transport_protocol"] == "TCP"
                and event["event_type"] == "tcp_packet"
                and "SYN" in flags
                and "ACK" not in flags
            )

        if simulation_protocol == "DNS":
            return (
                event["transport_protocol"] == "UDP"
                and event.get("application_protocol") == "DNS"
                and event["event_type"] == "dns_query"
            )

        if simulation_protocol == "HTTP":
            return (
                event["transport_protocol"] == "TCP"
                and event.get("application_protocol") == "HTTP"
                and event["event_type"] == "http_request"
            )

        return False

    def correlate(
        self,
        simulation: Mapping[str, Any],
        events: Sequence[Mapping[str, Any]],
    ) -> CorrelationResult:
        """
        Match observed operations to one Red Team simulation.

        Matching requires:
        - The same destination IP and port.
        - The expected protocol and event type.
        - An observation timestamp inside the simulation window.
        - A source IP and source port identifying the client socket.

        Repeated matching events from the same client socket count once.
        """

        if not isinstance(simulation, Mapping):
            raise CorrelationError(
                "Simulation must be a mapping."
            )

        if isinstance(events, (str, bytes)) or not isinstance(
            events, Sequence
        ):
            raise CorrelationError(
                "Events must be a sequence of event mappings."
            )

        try:
            validate_record("simulation", dict(simulation))
        except DataValidationError as exc:
            raise CorrelationError(
                f"Invalid simulation manifest: {exc}"
            ) from exc

        protocol = simulation["protocol"]
        target = simulation["target"]

        try:
            target_ip = str(ip_address(target["ip"]))
        except ValueError as exc:
            raise CorrelationError(
                "Simulation target IP is invalid."
            ) from exc

        target_port = target["port"]

        started_at = self._parse_timestamp(
            simulation["started_at"],
            "started_at",
        )
        ended_at = self._parse_timestamp(
            simulation["ended_at"],
            "ended_at",
        )

        if ended_at < started_at:
            raise CorrelationError(
                "Simulation ended_at cannot precede started_at."
            )

        # Each source socket represents one logical simulator operation.
        observed_sockets: set[tuple[str, int]] = set()
        matched_events: list[dict[str, Any]] = []

        for index, event in enumerate(events):
            if not isinstance(event, Mapping):
                raise CorrelationError(
                    f"Event at index {index} must be a mapping."
                )

            try:
                normalized_event = dict(event)
                validate_record(
                    "network_event",
                    normalized_event,
                )
            except DataValidationError as exc:
                raise CorrelationError(
                    f"Invalid network event at index {index}: {exc}"
                ) from exc

            destination = event["destination"]
            source = event["source"]

            # Only traffic directed toward the simulated target is relevant.
            try:
                event_destination_ip = str(
                    ip_address(destination["ip"])
                )
            except ValueError:
                continue

            if (
                event_destination_ip != target_ip
                or destination.get("port") != target_port
            ):
                continue

            if not self._matches_protocol(protocol, event):
                continue

            observed_at = self._parse_timestamp(
                event["observed_at"],
                f"events[{index}].observed_at",
            )

            if not started_at <= observed_at <= ended_at:
                continue

            # Source ports distinguish separate simulator operations.
            source_port = source.get("port")

            if source_port is None:
                continue

            try:
                source_ip = str(ip_address(source["ip"]))
            except ValueError:
                continue

            socket_identity = (source_ip, source_port)

            if socket_identity in observed_sockets:
                continue

            observed_sockets.add(socket_identity)
            matched_events.append(normalized_event)

        return CorrelationResult(
            simulation_id=simulation["simulation_id"],
            matched_events=tuple(matched_events),
        )
