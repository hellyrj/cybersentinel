"""Convert parsed packet observations into schema-compliant events."""

from datetime import datetime, timezone
from math import isfinite
from uuid import UUID, uuid4

from cybersentinel.blue_team.packet_processor import (
    PacketProcessingResult,
)
from cybersentinel.shared.validation import validate_record


class NetworkEventBuildError(ValueError):
    """Raised when a network event cannot be constructed."""


class NetworkEventBuilder:
    """Build normalized network events from packet-processing results."""

    SCHEMA_VERSION = "1.0"

    @staticmethod
    def _utc_timestamp(timestamp: float) -> str:
        """Convert a Unix timestamp into a UTC ISO-8601 string."""

        if not isinstance(timestamp, (int, float)):
            raise NetworkEventBuildError(
                "Timestamp must be numeric."
            )

        if not isfinite(timestamp) or timestamp < 0:
            raise NetworkEventBuildError(
                "Timestamp must be finite and non-negative."
            )

        try:
            return (
                datetime.fromtimestamp(timestamp, timezone.utc)
                .isoformat(timespec="microseconds")
                .replace("+00:00", "Z")
            )
        except (OverflowError, OSError, ValueError) as exc:
            raise NetworkEventBuildError(
                "Timestamp is outside the supported range."
            ) from exc

    @staticmethod
    def _validate_uuid(value: str, field_name: str) -> str:
        """Validate and normalize a UUID string."""

        try:
            return str(UUID(value))
        except (ValueError, TypeError, AttributeError) as exc:
            raise NetworkEventBuildError(
                f"{field_name} must be a valid UUID."
            ) from exc

    @staticmethod
    def _endpoint(ip: str, port: int | None) -> dict:
        """Build a network endpoint."""

        endpoint = {"ip": ip}

        if port is not None:
            endpoint["port"] = port

        return endpoint

    @staticmethod
    def _tcp_metadata(packet) -> dict:
        """Extract TCP metadata."""

        if packet.transport_protocol != "TCP":
            return {}

        return {
            "tcp_flags": list(packet.tcp_flags),
        }

    def build(
        self,
        result: PacketProcessingResult,
        capture_session_id: str,
        processed_at: float | None = None,
    ) -> tuple[dict, ...]:
        """Build validated events from one packet-processing result."""

        if not isinstance(result, PacketProcessingResult):
            raise NetworkEventBuildError(
                "Result must be a PacketProcessingResult."
            )

        capture_session_id = self._validate_uuid(
            capture_session_id,
            "capture_session_id",
        )

        if result.parsed_packet is None:
            return ()

        packet = result.parsed_packet

        observed_at = self._utc_timestamp(packet.timestamp)

        if processed_at is None:
            processed_at = datetime.now(timezone.utc).timestamp()

        processed_at_string = self._utc_timestamp(processed_at)

        source = self._endpoint(
            packet.source_ip,
            packet.source_port,
        )

        destination = self._endpoint(
            packet.destination_ip,
            packet.destination_port,
        )

        status = (
            "failed" if result.errors else "processed"
        )

        events = []

        def add_event(
            event_type: str,
            application_protocol: str | None = None,
            protocol_metadata: dict | None = None,
        ) -> None:
            event = {
                "schema_version": self.SCHEMA_VERSION,
                "event_id": str(uuid4()),
                "capture_session_id": capture_session_id,
                "observed_at": observed_at,
                "source": source,
                "destination": destination,
                "transport_protocol": packet.transport_protocol,
                "event_type": event_type,
                "processing_status": status,
                "processed_at": processed_at_string,
                "packet_length": packet.packet_length,
            }

            if application_protocol is not None:
                event["application_protocol"] = application_protocol

            if protocol_metadata:
                event["protocol_metadata"] = protocol_metadata

            try:
                validate_record("network_event", event)
            except Exception as exc:
                raise NetworkEventBuildError(
                    f"Generated event failed schema validation: {exc}"
                ) from exc

            events.append(event)

        # DNS observations.
        if result.dns is not None:
            dns = result.dns

            if not dns.is_response:
                for question in dns.questions:
                    add_event(
                        event_type="dns_query",
                        application_protocol="DNS",
                        protocol_metadata={
                            "dns_query_name": question.query_name,
                            "dns_query_type": question.query_type,
                        },
                    )

                if dns.questions:
                    return tuple(events)

            else:
                metadata = {
                    "dns_response_code": dns.response_code,
                }

                if dns.questions:
                    metadata["dns_query_name"] = (
                        dns.questions[0].query_name
                    )
                    metadata["dns_query_type"] = (
                        dns.questions[0].query_type
                    )

                add_event(
                    event_type="udp_packet",
                    application_protocol="DNS",
                    protocol_metadata=metadata,
                )

                return tuple(events)

        # HTTP observations.
        if result.http_observations:
            for observation in result.http_observations:
                if observation.message_is_request:
                    metadata = {
                        "http_method": observation.parsed.method,
                        "http_path": observation.parsed.path,
                    }

                    add_event(
                        event_type="http_request",
                        application_protocol="HTTP",
                        protocol_metadata=metadata,
                    )

                else:
                    metadata = {
                        "http_status_code": (
                            observation.parsed.status_code
                        ),
                    }

                    add_event(
                        event_type="tcp_packet",
                        application_protocol="HTTP",
                        protocol_metadata=metadata,
                    )

            return tuple(events)

        # Ordinary TCP, UDP, ICMP, or other traffic.
        if packet.transport_protocol == "TCP":
            add_event(
                event_type="tcp_packet",
                protocol_metadata=self._tcp_metadata(packet),
            )

        elif packet.transport_protocol == "UDP":
            add_event(event_type="udp_packet")

        else:
            add_event(event_type="other")

        return tuple(events)