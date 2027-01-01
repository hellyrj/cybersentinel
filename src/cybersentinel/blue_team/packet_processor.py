
"""Blue Team packet-processing pipeline.

Connects protocol parsing, DNS parsing, TCP tracking, TCP reassembly,
and HTTP message extraction.

This module observes and normalizes network traffic. It does not
classify traffic as malicious or generate security alerts.
"""

from dataclasses import dataclass, field

from scapy.layers.dns import DNS
from scapy.layers.inet import UDP
from scapy.packet import Packet

from cybersentinel.blue_team.dns_parser import (
    DNSParser,
    DNSParsingError,
    ParsedDNS,
)
from cybersentinel.blue_team.http_parser import (
    HTTPParser,
    HTTPParsingError,
    ParsedHTTP,
)
from cybersentinel.blue_team.http_stream_parser import (
    HTTPStreamError,
    HTTPStreamParser,
)
from cybersentinel.blue_team.protocol_parser import (
    PacketParsingError,
    ParsedPacket,
    ProtocolParser,
)
from cybersentinel.blue_team.tcp_connection_tracker import (
    TCPConnectionError,
    TCPConnectionState,
    TCPConnectionTracker,
    TCPConnectionUpdate,
)
from cybersentinel.blue_team.tcp_reassembly import (
    TCPDirection,
    TCPFlowKey,
    TCPReassemblyError,
)


@dataclass(frozen=True, slots=True)
class HTTPObservation:
    """One successfully framed and parsed HTTP message."""

    direction: TCPDirection
    message_is_request: bool
    parsed: ParsedHTTP


@dataclass(frozen=True, slots=True)
class PacketProcessingResult:
    """Normalized observations and errors for one input packet."""

    parsed_packet: ParsedPacket | None

    dns: ParsedDNS | None = None
    tcp_update: TCPConnectionUpdate | None = None

    http_observations: tuple[HTTPObservation, ...] = ()

    errors: tuple[str, ...] = ()


@dataclass(slots=True)
class PacketProcessor:
    """Coordinate Blue Team network protocol processing."""

    http_ports: frozenset[int] = field(
        default_factory=lambda: frozenset({80, 8000, 8080})
    )

    protocol_parser: ProtocolParser = field(
        default_factory=ProtocolParser
    )

    dns_parser: DNSParser = field(
        default_factory=DNSParser
    )

    http_parser: HTTPParser = field(
        default_factory=HTTPParser
    )

    tcp_tracker: TCPConnectionTracker = field(
        default_factory=TCPConnectionTracker
    )

    http_max_buffered_bytes: int = 1_048_576

    _http_streams: dict[
        tuple[TCPFlowKey, TCPDirection],
        HTTPStreamParser,
    ] = field(default_factory=dict, init=False, repr=False)

    def __post_init__(self) -> None:
        """Validate processor configuration."""

        if not isinstance(self.http_ports, frozenset):
            self.http_ports = frozenset(self.http_ports)

        if any(
            not isinstance(port, int) or not 1 <= port <= 65535
            for port in self.http_ports
        ):
            raise ValueError(
                "HTTP ports must be integers between 1 and 65535."
            )

        if self.http_max_buffered_bytes < 1:
            raise ValueError(
                "HTTP maximum buffer size must be positive."
            )

    @property
    def tracked_http_streams(self) -> int:
        """Return the number of active directional HTTP parsers."""

        return len(self._http_streams)

    def process(self, packet: Packet) -> PacketProcessingResult:
        """Process one Scapy packet and return normalized observations."""

        errors: list[str] = []

        # Stage 1: Extract network and transport metadata.
        try:
            parsed_packet = self.protocol_parser.parse(packet)
        except PacketParsingError as exc:
            return PacketProcessingResult(
                parsed_packet=None,
                errors=(f"Protocol parsing failed: {exc}",),
            )

        dns_result = None
        tcp_update = None
        http_observations: list[HTTPObservation] = []

        # Stage 2: Parse DNS when a DNS layer is present.
        # Also recognize valid DNS questions carried over non-standard
        # UDP ports, where Scapy may leave the payload undecoded.
        dns_packet = packet

        if not packet.haslayer(DNS) and packet.haslayer(UDP):
            udp_payload = bytes(packet[UDP].payload)

            if len(udp_payload) >= 12:
                try:
                    decoded_dns = DNS(udp_payload)

                    if (
                        int(decoded_dns.qdcount) > 0
                        and decoded_dns.qd is not None
                    ):
                        dns_packet = packet.copy()
                        dns_packet[UDP].remove_payload()
                        dns_packet[UDP].add_payload(decoded_dns)

                except (ValueError, TypeError):
                    pass

        if dns_packet.haslayer(DNS):
            try:
                dns_result = self.dns_parser.parse(dns_packet)
            except DNSParsingError as exc:
                errors.append(f"DNS parsing failed: {exc}")

        # Stage 3: Track TCP and reconstruct directional streams.
        if parsed_packet.transport_protocol == "TCP":
            try:
                tcp_update = self.tcp_tracker.process(parsed_packet)

            except (
                TCPConnectionError,
                TCPReassemblyError,
                ValueError,
            ) as exc:
                errors.append(f"TCP processing failed: {exc}")

            else:
                connection_key = tcp_update.connection.flow_key
                direction = tcp_update.direction

                # Stage 4: Frame and parse HTTP on configured ports.
                is_http_port = (
                    parsed_packet.source_port in self.http_ports
                    or parsed_packet.destination_port in self.http_ports
                )

                if is_http_port and tcp_update.reconstructed_payload:
                    stream_key = (connection_key, direction)

                    stream_parser = self._http_streams.get(stream_key)

                    if stream_parser is None:
                        stream_parser = HTTPStreamParser(
                            max_buffered_bytes=self.http_max_buffered_bytes
                        )

                        self._http_streams[stream_key] = stream_parser

                    try:
                        messages = stream_parser.feed(
                            tcp_update.reconstructed_payload
                        )

                        for message in messages:
                            try:
                                parsed_http = self.http_parser.parse_bytes(
                                    message.raw
                                )

                                if parsed_http.is_request != message.is_request:
                                    raise HTTPParsingError(
                                        "HTTP message type disagrees with "
                                        "the stream framing result."
                                    )

                                http_observations.append(
                                    HTTPObservation(
                                        direction=direction,
                                        message_is_request=message.is_request,
                                        parsed=parsed_http,
                                    )
                                )

                            except HTTPParsingError as exc:
                                errors.append(
                                    f"HTTP message parsing failed: {exc}"
                                )

                    except HTTPStreamError as exc:
                        errors.append(
                            f"HTTP stream framing failed: {exc}"
                        )

                        # Discard an invalid stream rather than continuing
                        # with potentially unreliable message boundaries.
                        self._http_streams.pop(stream_key, None)

                # Stage 5: Remove parser state for terminal connections.
                if tcp_update.state in {
                    TCPConnectionState.CLOSED,
                    TCPConnectionState.RESET,
                    TCPConnectionState.EXPIRED,
                }:
                    self._remove_http_streams(connection_key)

        return PacketProcessingResult(
            parsed_packet=parsed_packet,
            dns=dns_result,
            tcp_update=tcp_update,
            http_observations=tuple(http_observations),
            errors=tuple(errors),
        )

    def expire_idle_connections(
        self,
        current_time: float,
    ) -> int:
        """Expire idle TCP connections and clean up their HTTP parsers."""

        expired = self.tcp_tracker.expire_idle(current_time)

        for connection in expired:
            self._remove_http_streams(connection.flow_key)

        return len(expired)

    def _remove_http_streams(
        self,
        flow_key: TCPFlowKey,
    ) -> None:
        """Remove both directional HTTP parsers for one TCP connection."""

        keys_to_remove = [
            key
            for key in self._http_streams
            if key[0] == flow_key
        ]

        for key in keys_to_remove:
            del self._http_streams[key]
