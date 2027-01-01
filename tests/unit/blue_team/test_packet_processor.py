
"""Integration tests for the Blue Team packet processor."""

import pytest

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.packet import Raw

from cybersentinel.blue_team.packet_processor import PacketProcessor
from cybersentinel.blue_team.tcp_connection_tracker import (
    TCPConnectionState,
    TCPConnectionTracker,
)


def make_tcp_packet(
    payload: bytes = b"",
    source_ip: str = "192.168.1.10",
    destination_ip: str = "192.168.1.20",
    source_port: int = 50000,
    destination_port: int = 8080,
    sequence: int = 100,
    flags: str = "PA",
    timestamp: float = 1.0,
):
    """Build a TCP packet for integration testing."""

    packet = (
        IP(src=source_ip, dst=destination_ip)
        / TCP(
            sport=source_port,
            dport=destination_port,
            seq=sequence,
            flags=flags,
        )
    )

    if payload:
        packet = packet / Raw(load=payload)

    packet.time = timestamp

    return packet


def test_rejects_packet_without_ip_layer():
    processor = PacketProcessor()

    result = processor.process(TCP())

    assert result.parsed_packet is None
    assert result.errors
    assert result.errors[0].startswith("Protocol parsing failed:")


def test_processes_dns_query():
    processor = PacketProcessor()

    packet = (
        IP(src="192.168.1.10", dst="8.8.8.8")
        / UDP(sport=53000, dport=53)
        / DNS(
            rd=1,
            qd=DNSQR(qname="example.com"),
        )
    )

    packet.time = 1.0

    result = processor.process(packet)

    assert result.parsed_packet is not None
    assert result.parsed_packet.transport_protocol == "UDP"

    assert result.dns is not None
    assert result.dns.is_response is False
    assert len(result.dns.questions) == 1
    assert result.dns.questions[0].query_name == "example.com"
    assert result.dns.questions[0].query_type == "A"

    assert not result.errors


def test_processes_dns_query_on_nonstandard_udp_port():
    processor = PacketProcessor()

    dns_payload = bytes(
        DNS(
            rd=1,
            qd=DNSQR(qname="test.example", qtype="A"),
        )
    )

    packet = (
        IP(src="127.0.0.1", dst="127.0.0.1")
        / UDP(sport=45015, dport=53535)
        / Raw(load=dns_payload)
    )
    packet.time = 1.0

    result = processor.process(packet)

    assert result.parsed_packet is not None
    assert result.dns is not None
    assert result.dns.is_response is False
    assert result.dns.questions[0].query_name == "test.example"
    assert result.dns.questions[0].query_type == "A"
    assert not result.errors


def test_processes_complete_http_request():
    processor = PacketProcessor()

    request = (
        b"GET /health HTTP/1.1\r\n"
        b"Host: localhost:8080\r\n"
        b"\r\n"
    )

    result = processor.process(
        make_tcp_packet(payload=request)
    )

    assert result.parsed_packet is not None
    assert result.tcp_update is not None

    assert len(result.http_observations) == 1

    observation = result.http_observations[0]

    assert observation.message_is_request is True
    assert observation.parsed.is_request is True
    assert observation.parsed.method == "GET"
    assert observation.parsed.path == "/health"
    assert observation.parsed.host == "localhost:8080"

    assert not result.errors


def test_waits_for_complete_split_http_request():
    processor = PacketProcessor()

    first_part = (
        b"GET /health HTTP/1.1\r\n"
        b"Host: local"
    )

    second_part = b"host:8080\r\n\r\n"

    first_result = processor.process(
        make_tcp_packet(
            payload=first_part,
            sequence=100,
        )
    )

    assert first_result.http_observations == ()
    assert processor.tracked_http_streams == 1

    second_result = processor.process(
        make_tcp_packet(
            payload=second_part,
            sequence=100 + len(first_part),
            timestamp=2.0,
        )
    )

    assert len(second_result.http_observations) == 1

    observation = second_result.http_observations[0]

    assert observation.parsed.method == "GET"
    assert observation.parsed.path == "/health"
    assert observation.parsed.host == "localhost:8080"

    assert not second_result.errors


def test_keeps_http_directions_separate():
    processor = PacketProcessor()

    request = (
        b"GET / HTTP/1.1\r\n"
        b"Host: localhost:8080\r\n"
        b"\r\n"
    )

    response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Length: 2\r\n"
        b"\r\n"
        b"OK"
    )

    request_result = processor.process(
        make_tcp_packet(
            payload=request,
            sequence=100,
        )
    )

    response_result = processor.process(
        make_tcp_packet(
            payload=response,
            source_ip="192.168.1.20",
            destination_ip="192.168.1.10",
            source_port=8080,
            destination_port=50000,
            sequence=500,
            timestamp=2.0,
        )
    )

    assert len(request_result.http_observations) == 1
    assert len(response_result.http_observations) == 1

    assert (
        request_result.http_observations[0].direction
        != response_result.http_observations[0].direction
    )

    assert request_result.http_observations[0].parsed.is_request
    assert not response_result.http_observations[0].parsed.is_request

    assert response_result.http_observations[0].parsed.status_code == 200


def test_removes_http_state_when_connection_is_reset():
    processor = PacketProcessor()

    incomplete_request = (
        b"GET /health HTTP/1.1\r\n"
        b"Host: localhost"
    )

    processor.process(
        make_tcp_packet(payload=incomplete_request)
    )

    assert processor.tracked_http_streams == 1

    reset_result = processor.process(
        make_tcp_packet(
            flags="R",
            sequence=200,
            timestamp=2.0,
        )
    )

    assert reset_result.tcp_update is not None
    assert reset_result.tcp_update.state == TCPConnectionState.RESET

    assert processor.tracked_http_streams == 0


def test_expires_idle_connections_and_removes_http_state():
    tracker = TCPConnectionTracker(idle_timeout=1.0)

    processor = PacketProcessor(tcp_tracker=tracker)

    incomplete_request = (
        b"GET /health HTTP/1.1\r\n"
        b"Host: localhost"
    )

    processor.process(
        make_tcp_packet(
            payload=incomplete_request,
            timestamp=1.0,
        )
    )

    assert processor.tracked_http_streams == 1
    assert processor.tcp_tracker.active_count == 1

    expired_count = processor.expire_idle_connections(
        current_time=3.0
    )

    assert expired_count == 1
    assert processor.tracked_http_streams == 0
    assert processor.tcp_tracker.active_count == 0

    assert (
        processor.tcp_tracker.completed_connections[-1].state
        == TCPConnectionState.EXPIRED
    )


def test_discards_invalid_http_stream():
    processor = PacketProcessor()

    result = processor.process(
        make_tcp_packet(
            payload=b"NOT A VALID HTTP MESSAGE\r\n\r\n"
        )
    )

    assert result.http_observations == ()
    assert result.errors
    assert any(
        error.startswith("HTTP stream framing failed:")
        for error in result.errors
    )

    assert processor.tracked_http_streams == 0
