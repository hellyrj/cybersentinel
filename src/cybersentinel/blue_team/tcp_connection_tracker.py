
"""TCP connection lifecycle and bidirectional stream management."""

from collections import deque
from dataclasses import dataclass, field
from enum import Enum
from math import isfinite

from cybersentinel.blue_team.protocol_parser import ParsedPacket
from cybersentinel.blue_team.tcp_reassembly import (
    DirectionalTCPStream,
    TCPDirection,
    TCPFlowKey,
)


class TCPConnectionError(ValueError):
    """Raised when TCP connection tracking cannot proceed safely."""


class TCPConnectionLimitError(TCPConnectionError):
    """Raised when the active connection limit is reached."""


class TCPConnectionState(str, Enum):
    """Lifecycle states observed by the TCP connection tracker."""

    SYN_SENT = "SYN_SENT"
    SYN_ACK_RECEIVED = "SYN_ACK_RECEIVED"
    ESTABLISHED = "ESTABLISHED"
    MIDSTREAM = "MIDSTREAM"
    CLOSING = "CLOSING"
    CLOSED = "CLOSED"
    RESET = "RESET"
    EXPIRED = "EXPIRED"


_TERMINAL_STATES = {
    TCPConnectionState.CLOSED,
    TCPConnectionState.RESET,
    TCPConnectionState.EXPIRED,
}


@dataclass(slots=True)
class TCPConnection:
    """State and reconstructed streams for one TCP connection."""

    flow_key: TCPFlowKey

    forward_stream: DirectionalTCPStream
    reverse_stream: DirectionalTCPStream

    created_at: float
    last_seen: float

    state: TCPConnectionState

    initiator_direction: TCPDirection | None = None

    fin_directions: set[TCPDirection] = field(default_factory=set)

    packet_count: int = 0
    forward_packets: int = 0
    reverse_packets: int = 0

    payload_bytes: int = 0
    forward_payload_bytes: int = 0
    reverse_payload_bytes: int = 0

    def stream_for(
        self,
        direction: TCPDirection,
    ) -> DirectionalTCPStream:
        """Return the stream corresponding to packet direction."""

        if direction == "forward":
            return self.forward_stream

        return self.reverse_stream


@dataclass(frozen=True, slots=True)
class TCPConnectionUpdate:
    """Result of processing one TCP packet."""

    connection: TCPConnection
    direction: TCPDirection

    reconstructed_payload: bytes

    state: TCPConnectionState
    previous_state: TCPConnectionState

    created: bool


class TCPConnectionTracker:
    """
    Tracks active TCP connections and reconstructs both directions.

    Connection identity comes from the canonical four-tuple.
    Application data is reconstructed independently per direction.
    """

    def __init__(
        self,
        max_active_connections: int = 4096,
        idle_timeout: float = 120.0,
        max_buffered_bytes: int = 262144,
        max_buffer_distance: int = 1048576,
        max_completed_connections: int = 4096,
    ) -> None:
        if max_active_connections < 1:
            raise ValueError(
                "Maximum active connections must be greater than zero."
            )

        if not isfinite(idle_timeout) or idle_timeout <= 0:
            raise ValueError(
                "Idle timeout must be a finite positive number."
            )

        if max_completed_connections < 1:
            raise ValueError(
                "Maximum completed connections must be greater than zero."
            )

        self.max_active_connections = max_active_connections
        self.idle_timeout = idle_timeout
        self.max_buffered_bytes = max_buffered_bytes
        self.max_buffer_distance = max_buffer_distance

        self._active: dict[TCPFlowKey, TCPConnection] = {}

        self._completed: deque[TCPConnection] = deque(
            maxlen=max_completed_connections
        )

    @property
    def active_count(self) -> int:
        """Return the number of currently active connections."""

        return len(self._active)

    @property
    def completed_connections(self) -> tuple[TCPConnection, ...]:
        """Return a snapshot of recently completed connections."""

        return tuple(self._completed)

    def get_connection(
        self,
        flow_key: TCPFlowKey,
    ) -> TCPConnection | None:
        """Find an active connection by its canonical flow key."""

        return self._active.get(flow_key)

    def process(self, packet: ParsedPacket) -> TCPConnectionUpdate:
        """
        Process one parsed TCP packet.

        The packet must contain TCP sequence information and valid
        source and destination endpoints.
        """

        if packet.transport_protocol != "TCP":
            raise TCPConnectionError(
                "Only TCP packets can be processed."
            )

        if packet.tcp_sequence_number is None:
            raise TCPConnectionError(
                "TCP packet is missing its sequence number."
            )

        if not isfinite(packet.timestamp) or packet.timestamp < 0:
            raise TCPConnectionError(
                "Packet timestamp must be finite and non-negative."
            )

        try:
            flow_key, direction = TCPFlowKey.identify(packet)
        except (ValueError, TypeError) as exc:
            raise TCPConnectionError(
                "Unable to identify TCP connection."
            ) from exc

        flags = set(packet.tcp_flags)

        syn = "SYN" in flags
        ack = "ACK" in flags
        fin = "FIN" in flags
        rst = "RST" in flags

        connection = self._active.get(flow_key)
        created = False

        # A new SYN after a terminal state represents a reused four-tuple.
        if (
            connection is not None
            and connection.state in _TERMINAL_STATES
            and syn
            and not ack
        ):
            self._archive(flow_key, connection)
            connection = None

        if connection is None:
            connection = self._create_connection(
                flow_key=flow_key,
                direction=direction,
                packet=packet,
                syn=syn,
                ack=ack,
            )
            created = True

        previous_state = connection.state

        # Terminal connections do not accept further stream data.
        if connection.state in _TERMINAL_STATES:
            return TCPConnectionUpdate(
                connection=connection,
                direction=direction,
                reconstructed_payload=b"",
                state=connection.state,
                previous_state=previous_state,
                created=created,
            )

        connection.last_seen = max(
            connection.last_seen,
            packet.timestamp,
        )

        connection.packet_count += 1

        if direction == "forward":
            connection.forward_packets += 1
        else:
            connection.reverse_packets += 1

        payload = packet.tcp_payload

        connection.payload_bytes += len(payload)

        if direction == "forward":
            connection.forward_payload_bytes += len(payload)
        else:
            connection.reverse_payload_bytes += len(payload)

        # Only feed a stream when it has sequence-consuming information.
        # ACK-only packets must not initialize an otherwise unknown stream.
        reconstructed_payload = b""

        if syn or fin or payload:
            stream = connection.stream_for(direction)

            reconstructed_payload = stream.feed(
                sequence_number=packet.tcp_sequence_number,
                payload=payload,
                syn=syn,
                fin=fin,
            )

        self._update_handshake(
            connection=connection,
            direction=direction,
            syn=syn,
            ack=ack,
            
        )

        # RST terminates the connection immediately.
        if rst:
            connection.state = TCPConnectionState.RESET

        elif fin:
            connection.fin_directions.add(direction)

            if len(connection.fin_directions) == 2:
                connection.state = TCPConnectionState.CLOSED
            else:
                connection.state = TCPConnectionState.CLOSING

        if connection.state in _TERMINAL_STATES:
            self._archive(flow_key, connection)

        return TCPConnectionUpdate(
            connection=connection,
            direction=direction,
            reconstructed_payload=reconstructed_payload,
            state=connection.state,
            previous_state=previous_state,
            created=created,
        )

    def expire_idle(self, current_time: float) -> list[TCPConnection]:
        """
        Expire active connections whose idle time reached the timeout.

        Uses packet timestamps supplied by the caller. This makes the
        behavior deterministic for offline PCAP processing.
        """

        if not isfinite(current_time) or current_time < 0:
            raise ValueError(
                "Current time must be finite and non-negative."
            )

        expired: list[TCPConnection] = []

        for flow_key, connection in list(self._active.items()):
            idle_duration = current_time - connection.last_seen

            if idle_duration < self.idle_timeout:
                continue

            connection.state = TCPConnectionState.EXPIRED

            self._archive(flow_key, connection)
            expired.append(connection)

        return expired

    def _create_connection(
        self,
        flow_key: TCPFlowKey,
        direction: TCPDirection,
        packet: ParsedPacket,
        syn: bool,
        ack: bool,
    ) -> TCPConnection:
        """Create and register a new connection."""

        if len(self._active) >= self.max_active_connections:
            raise TCPConnectionLimitError(
                "Maximum active TCP connection limit reached."
            )

        if syn and ack:
            state = TCPConnectionState.SYN_ACK_RECEIVED
            initiator = (
                "reverse" if direction == "forward" else "forward"
            )

        elif syn:
            state = TCPConnectionState.SYN_SENT
            initiator = direction

        else:
            state = TCPConnectionState.MIDSTREAM
            initiator = None

        connection = TCPConnection(
            flow_key=flow_key,
            forward_stream=DirectionalTCPStream(
                max_buffered_bytes=self.max_buffered_bytes,
                max_buffer_distance=self.max_buffer_distance,
            ),
            reverse_stream=DirectionalTCPStream(
                max_buffered_bytes=self.max_buffered_bytes,
                max_buffer_distance=self.max_buffer_distance,
            ),
            created_at=packet.timestamp,
            last_seen=packet.timestamp,
            state=state,
            initiator_direction=initiator,
        )

        self._active[flow_key] = connection

        return connection

    @staticmethod
    def _update_handshake(
        connection: TCPConnection,
        direction: TCPDirection,
        syn: bool,
        ack: bool,
    ) -> None:
        """Update the observed TCP handshake state."""

        if connection.state in _TERMINAL_STATES:
            return

        if syn and ack:
            if connection.initiator_direction is None:
                connection.initiator_direction = (
                    "reverse" if direction == "forward" else "forward"
                )

            if direction != connection.initiator_direction:
                connection.state = TCPConnectionState.SYN_ACK_RECEIVED

            return

        if syn and not ack:
            if connection.initiator_direction is None:
                connection.initiator_direction = direction

                connection.state = TCPConnectionState.SYN_SENT

            return

        if (
            ack
            and connection.state == TCPConnectionState.SYN_ACK_RECEIVED
            and direction == connection.initiator_direction
        ):
            connection.state = TCPConnectionState.ESTABLISHED

    def _archive(
        self,
        flow_key: TCPFlowKey,
        connection: TCPConnection,
    ) -> None:
        """Move a completed connection out of the active collection."""

        if self._active.get(flow_key) is connection:
            del self._active[flow_key]

        if connection not in self._completed:
            self._completed.append(connection)
