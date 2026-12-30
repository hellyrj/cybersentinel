"""TCP connection identification and directional stream reconstruction."""

from dataclasses import dataclass
from ipaddress import ip_address
from typing import Literal


TCPDirection = Literal["forward", "reverse"]

_SEQUENCE_MODULUS = 2**32
_SEQUENCE_MASK = _SEQUENCE_MODULUS - 1
_SEQUENCE_HALF = _SEQUENCE_MODULUS // 2


class TCPReassemblyError(ValueError):
    """Raised when TCP stream reconstruction cannot continue safely."""


@dataclass(frozen=True, slots=True, order=True)
class TCPEndpoint:
    """Identifies one TCP endpoint using its IP address and port."""

    ip: str
    port: int

    def __post_init__(self) -> None:
        try:
            normalized_ip = str(ip_address(self.ip))
        except ValueError as exc:
            raise ValueError(
                "Endpoint must contain a valid IP address."
            ) from exc

        if not 1 <= self.port <= 65535:
            raise ValueError(
                "TCP port must be between 1 and 65535."
            )

        object.__setattr__(self, "ip", normalized_ip)


@dataclass(frozen=True, slots=True)
class TCPFlowKey:
    """Canonical identity of a bidirectional TCP connection."""

    endpoint_a: TCPEndpoint
    endpoint_b: TCPEndpoint

    @classmethod
    def identify(
        cls,
        packet,
    ) -> tuple["TCPFlowKey", TCPDirection]:
        """Identify a connection and the direction of one packet."""

        if packet.transport_protocol != "TCP":
            raise ValueError("Only TCP packets can identify TCP flows.")

        if (
            packet.source_port is None
            or packet.destination_port is None
        ):
            raise ValueError(
                "TCP packets must contain source and destination ports."
            )

        source = TCPEndpoint(
            ip=packet.source_ip,
            port=packet.source_port,
        )

        destination = TCPEndpoint(
            ip=packet.destination_ip,
            port=packet.destination_port,
        )

        if source == destination:
            raise ValueError(
                "TCP source and destination endpoints cannot be identical."
            )

        if source < destination:
            return cls(source, destination), "forward"

        return cls(destination, source), "reverse"


class DirectionalTCPStream:
    """
    Reconstructs one direction of a TCP byte stream.

    SYN and FIN each consume one sequence number.
    Payload consumes one sequence number per byte.

    Out-of-order payload and FIN positions are buffered.
    Buffered overlapping bytes use a first-seen-wins policy.
    """

    def __init__(
        self,
        initial_sequence: int | None = None,
        max_buffered_bytes: int = 262144,
        max_buffer_distance: int = 1048576,
    ) -> None:
        if max_buffered_bytes < 1:
            raise ValueError(
                "Maximum buffered bytes must be greater than zero."
            )

        if max_buffer_distance < 1:
            raise ValueError(
                "Maximum buffer distance must be greater than zero."
            )

        if initial_sequence is not None:
            if not 0 <= initial_sequence <= _SEQUENCE_MASK:
                raise ValueError(
                    "Initial sequence number must be a 32-bit unsigned integer."
                )

        self.expected_sequence = initial_sequence
        self.max_buffered_bytes = max_buffered_bytes
        self.max_buffer_distance = max_buffer_distance

        # Payload bytes are stored by offset from expected_sequence.
        self._pending: dict[int, int] = {}

        # FIN positions are stored separately because FIN is not payload.
        self._pending_fin_offsets: set[int] = set()

        self.has_conflicting_overlap = False

    @property
    def buffered_bytes(self) -> int:
        """Return the number of payload bytes waiting for missing data."""

        return len(self._pending)

    def feed(
        self,
        sequence_number: int,
        payload: bytes,
        syn: bool = False,
        fin: bool = False,
    ) -> bytes:
        """
        Add a TCP segment and return newly reconstructed contiguous bytes.

        SYN consumes one sequence number before the payload.
        FIN consumes one sequence number after the payload.
        """

        if not 0 <= sequence_number <= _SEQUENCE_MASK:
            raise TCPReassemblyError(
                "Sequence number must be a 32-bit unsigned integer."
            )

        if not isinstance(payload, bytes):
            raise TCPReassemblyError(
                "TCP payload must be bytes."
            )

        if len(payload) > self.max_buffered_bytes:
            raise TCPReassemblyError(
                "TCP segment exceeds the configured buffer limit."
            )

        payload_sequence = (
            (sequence_number + 1) & _SEQUENCE_MASK
            if syn
            else sequence_number
        )

        if self.expected_sequence is None:
            self.expected_sequence = payload_sequence

        additions: dict[int, int] = {}

        for index, byte_value in enumerate(payload):
            absolute_sequence = (
                payload_sequence + index
            ) & _SEQUENCE_MASK

            offset = (
                absolute_sequence - self.expected_sequence
            ) & _SEQUENCE_MASK

            if offset >= _SEQUENCE_HALF:
                continue

            if offset > self.max_buffer_distance:
                raise TCPReassemblyError(
                    "Out-of-order segment exceeds the buffer distance limit."
                )

            existing = self._pending.get(offset)

            if existing is not None:
                if existing != byte_value:
                    self.has_conflicting_overlap = True
                continue

            additions[offset] = byte_value

        # FIN follows the payload in TCP sequence space.
        if fin:
            fin_sequence = (
                payload_sequence + len(payload)
            ) & _SEQUENCE_MASK

            fin_offset = (
                fin_sequence - self.expected_sequence
            ) & _SEQUENCE_MASK

            # Ignore a retransmitted FIN that is already behind us.
            if fin_offset < _SEQUENCE_HALF:
                if fin_offset > self.max_buffer_distance:
                    raise TCPReassemblyError(
                        "FIN exceeds the configured buffer distance limit."
                    )

                self._pending_fin_offsets.add(fin_offset)

        if len(self._pending) + len(additions) > self.max_buffered_bytes:
            raise TCPReassemblyError(
                "TCP stream buffer limit exceeded."
            )

        self._pending.update(additions)

        reconstructed = bytearray()

        while True:
            # Release all currently contiguous payload bytes.
            contiguous_length = 0

            while contiguous_length in self._pending:
                contiguous_length += 1

            if contiguous_length:
                reconstructed.extend(
                    self._pending.pop(offset)
                    for offset in range(contiguous_length)
                )

                self._pending = {
                    offset - contiguous_length: value
                    for offset, value in self._pending.items()
                }

                self._pending_fin_offsets = {
                    offset - contiguous_length
                    for offset in self._pending_fin_offsets
                }

                self.expected_sequence = (
                    self.expected_sequence + contiguous_length
                ) & _SEQUENCE_MASK

                continue

            # FIN can be consumed only when all preceding payload
            # has been reconstructed.
            if 0 in self._pending_fin_offsets:
                self._pending_fin_offsets.remove(0)

                self.expected_sequence = (
                    self.expected_sequence + 1
                ) & _SEQUENCE_MASK

                self._pending = {
                    offset - 1: value
                    for offset, value in self._pending.items()
                }

                self._pending_fin_offsets = {
                    offset - 1
                    for offset in self._pending_fin_offsets
                }

                continue

            break

        return bytes(reconstructed)