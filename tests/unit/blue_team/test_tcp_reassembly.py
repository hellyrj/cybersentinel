
"""Tests for TCP connection identification."""

import pytest

from scapy.all import Ether, IP, TCP

from cybersentinel.blue_team.protocol_parser import ProtocolParser
from cybersentinel.blue_team.tcp_reassembly import (
    TCPDirection,
    TCPFlowKey,
    TCPEndpoint,
)


@pytest.fixture
def parser():
    return ProtocolParser()


def parse_tcp_packet(parser, source_ip, destination_ip, source_port, destination_port):
    packet = (
        Ether()
        / IP(src=source_ip, dst=destination_ip)
        / TCP(sport=source_port, dport=destination_port)
    )

    return parser.parse(packet)


def test_identifies_forward_tcp_flow(parser):
    packet = parse_tcp_packet(
        parser,
        "192.168.1.10",
        "192.168.1.20",
        50000,
        8080,
    )

    flow, direction = TCPFlowKey.identify(packet)

    assert flow.endpoint_a == TCPEndpoint("192.168.1.10", 50000)
    assert flow.endpoint_b == TCPEndpoint("192.168.1.20", 8080)
    assert direction == "forward"


def test_reverse_packets_share_same_flow(parser):
    forward_packet = parse_tcp_packet(
        parser,
        "192.168.1.10",
        "192.168.1.20",
        50000,
        8080,
    )

    reverse_packet = parse_tcp_packet(
        parser,
        "192.168.1.20",
        "192.168.1.10",
        8080,
        50000,
    )

    forward_flow, forward_direction = TCPFlowKey.identify(forward_packet)
    reverse_flow, reverse_direction = TCPFlowKey.identify(reverse_packet)

    assert forward_flow == reverse_flow
    assert forward_direction == "forward"
    assert reverse_direction == "reverse"


def test_different_ports_create_different_flows(parser):
    first_packet = parse_tcp_packet(
        parser,
        "192.168.1.10",
        "192.168.1.20",
        50000,
        8080,
    )

    second_packet = parse_tcp_packet(
        parser,
        "192.168.1.10",
        "192.168.1.20",
        50001,
        8080,
    )

    first_flow, _ = TCPFlowKey.identify(first_packet)
    second_flow, _ = TCPFlowKey.identify(second_packet)

    assert first_flow != second_flow


def test_different_ip_addresses_create_different_flows(parser):
    first_packet = parse_tcp_packet(
        parser,
        "192.168.1.10",
        "192.168.1.20",
        50000,
        8080,
    )

    second_packet = parse_tcp_packet(
        parser,
        "192.168.1.11",
        "192.168.1.20",
        50000,
        8080,
    )

    first_flow, _ = TCPFlowKey.identify(first_packet)
    second_flow, _ = TCPFlowKey.identify(second_packet)

    assert first_flow != second_flow


def test_rejects_non_tcp_packet(parser):
    from scapy.all import UDP

    packet = (
        Ether()
        / IP(src="192.168.1.10", dst="192.168.1.20")
        / UDP(sport=50000, dport=8080)
    )

    parsed_packet = parser.parse(packet)

    with pytest.raises(ValueError, match="Only TCP"):
        TCPFlowKey.identify(parsed_packet)


def test_rejects_invalid_endpoint_port():
    with pytest.raises(ValueError, match="between 1 and 65535"):
        TCPEndpoint("192.168.1.10", 70000)


def test_rejects_invalid_endpoint_ip():
    with pytest.raises(ValueError, match="valid IP"):
        TCPEndpoint("not-an-ip", 8080)


from cybersentinel.blue_team.tcp_reassembly import (
    DirectionalTCPStream,
    TCPReassemblyError,
)


def test_reconstructs_in_order_segments():
    stream = DirectionalTCPStream(initial_sequence=1000)

    first = stream.feed(1000, b"Hello ")
    second = stream.feed(1006, b"World")

    assert first == b"Hello "
    assert second == b"World"
    assert stream.expected_sequence == 1011

def test_reconstructs_out_of_order_segments():
    stream = DirectionalTCPStream(initial_sequence=1000)

    # Receive the second segment first.
    first = stream.feed(1005, b"World")

    assert first == b""
    assert stream.buffered_bytes == 5

    # Receive the missing first segment.
    second = stream.feed(1000, b"Hello")

    assert second == b"HelloWorld"
    assert stream.buffered_bytes == 0
    assert stream.expected_sequence == 1010

def test_ignores_duplicate_retransmission():
    stream = DirectionalTCPStream(initial_sequence=1000)

    first = stream.feed(1000, b"Hello")
    retransmission = stream.feed(1000, b"Hello")

    assert first == b"Hello"
    assert retransmission == b""
    assert stream.expected_sequence == 1005


def test_detects_conflicting_buffered_overlap():
    stream = DirectionalTCPStream(initial_sequence=1000)

    stream.feed(1005, b"World")
    result = stream.feed(1005, b"WORLD")

    assert result == b""
    assert stream.has_conflicting_overlap is True


def test_first_seen_bytes_win_on_overlap():
    stream = DirectionalTCPStream(initial_sequence=1000)

    stream.feed(1005, b"World")
    result = stream.feed(1000, b"HelloWORLD")

    assert result == b"HelloWorld"
    assert stream.has_conflicting_overlap is True


def test_handles_sequence_number_wraparound():
    stream = DirectionalTCPStream(
        initial_sequence=0xFFFFFFFE
    )

    first = stream.feed(0xFFFFFFFE, b"AB")
    second = stream.feed(0, b"CD")

    assert first == b"AB"
    assert second == b"CD"
    assert stream.expected_sequence == 2


def test_handles_syn_sequence_consumption():
    stream = DirectionalTCPStream()

    result = stream.feed(
        sequence_number=1000,
        payload=b"Hello",
        syn=True,
    )

    assert result == b"Hello"
    assert stream.expected_sequence == 1006


def test_empty_payload_does_not_advance_sequence():
    stream = DirectionalTCPStream(initial_sequence=1000)

    result = stream.feed(1000, b"")

    assert result == b""
    assert stream.expected_sequence == 1000


def test_rejects_payload_larger_than_buffer_limit():
    stream = DirectionalTCPStream(
        initial_sequence=1000,
        max_buffered_bytes=4,
    )

    with pytest.raises(TCPReassemblyError, match="exceeds"):
        stream.feed(1000, b"Hello")


def test_rejects_buffer_overflow():
    stream = DirectionalTCPStream(
        initial_sequence=1000,
        max_buffered_bytes=5,
    )

    stream.feed(1005, b"World")

    with pytest.raises(TCPReassemblyError, match="buffer limit"):
        stream.feed(1010, b"!")


def test_rejects_invalid_sequence_number():
    stream = DirectionalTCPStream(initial_sequence=1000)

    with pytest.raises(TCPReassemblyError, match="32-bit"):
        stream.feed(-1, b"Hello")


def test_rejects_non_bytes_payload():
    stream = DirectionalTCPStream(initial_sequence=1000)

    with pytest.raises(TCPReassemblyError, match="must be bytes"):
        stream.feed(1000, "Hello")

def test_rejects_segment_beyond_buffer_distance():
    stream = DirectionalTCPStream(
        initial_sequence=1000,
        max_buffered_bytes=100,
        max_buffer_distance=10,
    )

    with pytest.raises(TCPReassemblyError, match="distance limit"):
        stream.feed(1011, b"Hello")

def test_rejects_zero_buffer_distance():
    with pytest.raises(
        ValueError,
        match="Maximum buffer distance",
    ):
        DirectionalTCPStream(max_buffer_distance=0)


def test_rejects_negative_buffer_distance():
    with pytest.raises(
        ValueError,
        match="Maximum buffer distance",
    ):
        DirectionalTCPStream(max_buffer_distance=-1)


def test_fin_consumes_one_sequence_number():
    stream = DirectionalTCPStream(initial_sequence=1000)

    result = stream.feed(
        sequence_number=1000,
        payload=b"Hello",
        fin=True,
    )

    assert result == b"Hello"
    assert stream.expected_sequence == 1006


def test_fin_without_payload_consumes_one_sequence_number():
    stream = DirectionalTCPStream(initial_sequence=1000)

    result = stream.feed(
        sequence_number=1000,
        payload=b"",
        fin=True,
    )

    assert result == b""
    assert stream.expected_sequence == 1001


def test_out_of_order_fin_waits_for_missing_payload():
    stream = DirectionalTCPStream(initial_sequence=1000)

    # FIN arrives before the five preceding payload bytes.
    first = stream.feed(
        sequence_number=1005,
        payload=b"",
        fin=True,
    )

    assert first == b""
    assert stream.expected_sequence == 1000

    # The missing bytes arrive.
    second = stream.feed(
        sequence_number=1000,
        payload=b"Hello",
    )

    assert second == b"Hello"
    assert stream.expected_sequence == 1006


def test_retransmitted_fin_does_not_consume_sequence_twice():
    stream = DirectionalTCPStream(initial_sequence=1000)

    first = stream.feed(
        sequence_number=1000,
        payload=b"Hello",
        fin=True,
    )

    second = stream.feed(
        sequence_number=1005,
        payload=b"",
        fin=True,
    )

    assert first == b"Hello"
    assert second == b""
    assert stream.expected_sequence == 1006