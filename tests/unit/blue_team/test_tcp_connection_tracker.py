
"""Tests for TCP connection lifecycle tracking."""

import pytest

from cybersentinel.blue_team.protocol_parser import ParsedPacket
from cybersentinel.blue_team.tcp_connection_tracker import (
    TCPConnectionError,
    TCPConnectionState,
    TCPConnectionTracker,
)


CLIENT_IP = "10.0.0.1"
SERVER_IP = "10.0.0.2"

CLIENT_PORT = 50000
SERVER_PORT = 8080


def make_packet(
    source_ip=CLIENT_IP,
    destination_ip=SERVER_IP,
    source_port=CLIENT_PORT,
    destination_port=SERVER_PORT,
    flags=(),
    sequence=100,
    acknowledgment=0,
    payload=b"",
    timestamp=1.0,
    protocol="TCP",
):
    """Create a normalized packet for tracker tests."""

    return ParsedPacket(
        source_mac=None,
        destination_mac=None,
        source_ip=source_ip,
        destination_ip=destination_ip,
        transport_protocol=protocol,
        source_port=source_port,
        destination_port=destination_port,
        tcp_flags=tuple(flags),
        tcp_sequence_number=sequence,
        tcp_acknowledgment_number=acknowledgment,
        tcp_payload=payload,
        packet_length=40 + len(payload),
        timestamp=timestamp,
    )


def test_creates_connection_when_syn_is_received():
    tracker = TCPConnectionTracker()

    update = tracker.process(
        make_packet(flags=("SYN",), sequence=100)
    )

    assert update.created is True
    assert update.state == TCPConnectionState.SYN_SENT
    assert tracker.active_count == 1

    connection = update.connection

    assert connection.initiator_direction == "forward"
    assert connection.packet_count == 1
    assert connection.forward_packets == 1
    assert connection.reverse_packets == 0


def test_recognizes_syn_ack_response():
    tracker = TCPConnectionTracker()

    tracker.process(
        make_packet(flags=("SYN",), sequence=100)
    )

    update = tracker.process(
        make_packet(
            source_ip=SERVER_IP,
            destination_ip=CLIENT_IP,
            source_port=SERVER_PORT,
            destination_port=CLIENT_PORT,
            flags=("SYN", "ACK"),
            sequence=500,
            acknowledgment=101,
            timestamp=2.0,
        )
    )

    assert update.created is False
    assert update.state == TCPConnectionState.SYN_ACK_RECEIVED
    assert tracker.active_count == 1

    connection = update.connection

    assert connection.packet_count == 2
    assert connection.forward_packets == 1
    assert connection.reverse_packets == 1
    assert connection.reverse_stream.expected_sequence == 501


def test_completes_three_way_handshake():
    tracker = TCPConnectionTracker()

    # Step 1: Client sends SYN.
    first = tracker.process(
        make_packet(flags=("SYN",), sequence=100)
    )

    assert first.state == TCPConnectionState.SYN_SENT

    # Step 2: Server responds with SYN + ACK.
    second = tracker.process(
        make_packet(
            source_ip=SERVER_IP,
            destination_ip=CLIENT_IP,
            source_port=SERVER_PORT,
            destination_port=CLIENT_PORT,
            flags=("SYN", "ACK"),
            sequence=500,
            acknowledgment=101,
            timestamp=2.0,
        )
    )

    assert second.state == TCPConnectionState.SYN_ACK_RECEIVED

    # Step 3: Client sends final ACK.
    third = tracker.process(
        make_packet(
            flags=("ACK",),
            sequence=101,
            acknowledgment=501,
            timestamp=3.0,
        )
    )

    assert third.state == TCPConnectionState.ESTABLISHED
    assert third.created is False
    assert tracker.active_count == 1

    assert first.connection is second.connection
    assert second.connection is third.connection


def test_reverse_packets_share_the_same_connection():
    tracker = TCPConnectionTracker()

    first = tracker.process(
        make_packet(flags=("SYN",), sequence=100)
    )

    second = tracker.process(
        make_packet(
            source_ip=SERVER_IP,
            destination_ip=CLIENT_IP,
            source_port=SERVER_PORT,
            destination_port=CLIENT_PORT,
            flags=("SYN", "ACK"),
            sequence=500,
            acknowledgment=101,
            timestamp=2.0,
        )
    )

    assert first.connection is second.connection
    assert second.direction == "reverse"


def test_non_tcp_packet_is_rejected():
    tracker = TCPConnectionTracker()

    with pytest.raises(
        TCPConnectionError,
        match="Only TCP packets",
    ):
        tracker.process(
            make_packet(protocol="UDP")
        )


def test_packet_without_sequence_number_is_rejected():
    tracker = TCPConnectionTracker()

    packet = make_packet(flags=("SYN",))
    packet = ParsedPacket(
        source_mac=packet.source_mac,
        destination_mac=packet.destination_mac,
        source_ip=packet.source_ip,
        destination_ip=packet.destination_ip,
        transport_protocol=packet.transport_protocol,
        source_port=packet.source_port,
        destination_port=packet.destination_port,
        tcp_flags=packet.tcp_flags,
        tcp_sequence_number=None,
        tcp_acknowledgment_number=packet.tcp_acknowledgment_number,
        tcp_payload=packet.tcp_payload,
        packet_length=packet.packet_length,
        timestamp=packet.timestamp,
    )

    with pytest.raises(
        TCPConnectionError,
        match="missing its sequence number",
    ):
        tracker.process(packet)

def test_detects_connection_when_capture_starts_midstream():
    tracker = TCPConnectionTracker()

    update = tracker.process(
        make_packet(
            flags=("ACK", "PSH"),
            sequence=700,
            acknowledgment=1200,
            payload=b"Hello CyberSentinel",
        )
    )

    assert update.created is True
    assert update.state == TCPConnectionState.MIDSTREAM

    assert update.reconstructed_payload == b"Hello CyberSentinel"
    assert update.connection.packet_count == 1
    assert tracker.active_count == 1


def test_rejects_connections_when_active_limit_is_reached():
    from cybersentinel.blue_team.tcp_connection_tracker import (
        TCPConnectionLimitError,
    )

    tracker = TCPConnectionTracker(max_active_connections=1)

    tracker.process(
        make_packet(
            source_ip="10.0.0.1",
            destination_ip="10.0.0.2",
            source_port=50000,
            destination_port=8080,
            flags=("SYN",),
            sequence=100,
        )
    )

    with pytest.raises(
        TCPConnectionLimitError,
        match="Maximum active TCP connection limit reached",
    ):
        tracker.process(
            make_packet(
                source_ip="10.0.0.3",
                destination_ip="10.0.0.4",
                source_port=50001,
                destination_port=8080,
                flags=("SYN",),
                sequence=200,
            )
        )

    assert tracker.active_count == 1


def test_expires_connection_after_idle_timeout():
    tracker = TCPConnectionTracker(idle_timeout=30.0)

    tracker.process(
        make_packet(
            flags=("SYN",),
            sequence=100,
            timestamp=10.0,
        )
    )

    assert tracker.active_count == 1

    expired = tracker.expire_idle(current_time=39.0)

    assert expired == []
    assert tracker.active_count == 1

    expired = tracker.expire_idle(current_time=40.0)

    assert len(expired) == 1
    assert expired[0].state == TCPConnectionState.EXPIRED
    assert tracker.active_count == 0
    assert len(tracker.completed_connections) == 1


def test_rst_resets_and_archives_connection():
    tracker = TCPConnectionTracker()

    tracker.process(
        make_packet(
            flags=("SYN",),
            sequence=100,
            timestamp=1.0,
        )
    )

    update = tracker.process(
        make_packet(
            flags=("RST", "ACK"),
            sequence=101,
            acknowledgment=0,
            timestamp=2.0,
        )
    )

    assert update.state == TCPConnectionState.RESET
    assert tracker.active_count == 0

    completed = tracker.completed_connections

    assert len(completed) == 1
    assert completed[0].state == TCPConnectionState.RESET


def test_fin_closes_connection_after_both_directions_finish():
    tracker = TCPConnectionTracker()

    # Complete the three-way handshake.
    tracker.process(
        make_packet(
            flags=("SYN",),
            sequence=100,
            timestamp=1.0,
        )
    )

    tracker.process(
        make_packet(
            source_ip=SERVER_IP,
            destination_ip=CLIENT_IP,
            source_port=SERVER_PORT,
            destination_port=CLIENT_PORT,
            flags=("SYN", "ACK"),
            sequence=500,
            acknowledgment=101,
            timestamp=2.0,
        )
    )

    tracker.process(
        make_packet(
            flags=("ACK",),
            sequence=101,
            acknowledgment=501,
            timestamp=3.0,
        )
    )

    assert tracker.active_count == 1

    # Client initiates graceful shutdown.
    first_fin = tracker.process(
        make_packet(
            flags=("FIN", "ACK"),
            sequence=101,
            acknowledgment=501,
            timestamp=4.0,
        )
    )

    assert first_fin.state == TCPConnectionState.CLOSING
    assert tracker.active_count == 1

    # Server also closes its sending direction.
    second_fin = tracker.process(
        make_packet(
            source_ip=SERVER_IP,
            destination_ip=CLIENT_IP,
            source_port=SERVER_PORT,
            destination_port=CLIENT_PORT,
            flags=("FIN", "ACK"),
            sequence=501,
            acknowledgment=102,
            timestamp=5.0,
        )
    )

    assert second_fin.state == TCPConnectionState.CLOSED
    assert tracker.active_count == 0

    completed = tracker.completed_connections

    assert len(completed) == 1
    assert completed[0].state == TCPConnectionState.CLOSED
    assert len(completed[0].fin_directions) == 2


def test_fin_from_both_directions_closes_connection():
    tracker = TCPConnectionTracker()

    tracker.process(
        make_packet(flags=("SYN",), sequence=100, timestamp=1.0)
    )

    tracker.process(
        make_packet(
            source_ip=SERVER_IP,
            destination_ip=CLIENT_IP,
            source_port=SERVER_PORT,
            destination_port=CLIENT_PORT,
            flags=("SYN", "ACK"),
            sequence=500,
            acknowledgment=101,
            timestamp=2.0,
        )
    )

    tracker.process(
        make_packet(
            flags=("ACK",),
            sequence=101,
            acknowledgment=501,
            timestamp=3.0,
        )
    )

    first_fin = tracker.process(
        make_packet(
            flags=("FIN", "ACK"),
            sequence=101,
            acknowledgment=501,
            timestamp=4.0,
        )
    )

    assert first_fin.state == TCPConnectionState.CLOSING
    assert tracker.active_count == 1

    second_fin = tracker.process(
        make_packet(
            source_ip=SERVER_IP,
            destination_ip=CLIENT_IP,
            source_port=SERVER_PORT,
            destination_port=CLIENT_PORT,
            flags=("FIN", "ACK"),
            sequence=501,
            acknowledgment=102,
            timestamp=5.0,
        )
    )

    assert second_fin.state == TCPConnectionState.CLOSED
    assert tracker.active_count == 0
    assert len(tracker.completed_connections) == 1