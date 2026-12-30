
"""Tests for the Blue Team protocol parser."""

import pytest
from scapy.layers.inet6 import ICMPv6EchoRequest
from scapy.all import Ether, IP, IPv6, TCP, UDP, ICMP, ARP

from cybersentinel.blue_team.protocol_parser import (
    PacketParsingError,
    ProtocolParser,
)


@pytest.fixture
def parser():
    return ProtocolParser()


def test_parses_ethernet_ipv4_tcp(parser):
    packet = (
        Ether(src="00:11:22:33:44:55", dst="AA:BB:CC:DD:EE:FF")
        / IP(src="192.168.1.10", dst="192.168.1.20")
        / TCP(sport=51520, dport=443, flags="S")
    )

    result = parser.parse(packet)

    assert result.source_mac == "00:11:22:33:44:55"
    assert result.destination_mac == "aa:bb:cc:dd:ee:ff"
    assert result.source_ip == "192.168.1.10"
    assert result.destination_ip == "192.168.1.20"
    assert result.transport_protocol == "TCP"
    assert result.source_port == 51520
    assert result.destination_port == 443
    assert result.tcp_flags == ("SYN",)


def test_parses_tcp_multiple_flags(parser):
    packet = (
        Ether()
        / IP(src="10.0.0.1", dst="10.0.0.2")
        / TCP(sport=12345, dport=80, flags="SA")
    )

    result = parser.parse(packet)

    assert result.tcp_flags == ("SYN", "ACK")


def test_parses_ipv4_udp(parser):
    packet = (
        Ether()
        / IP(src="192.168.1.5", dst="192.168.1.1")
        / UDP(sport=53000, dport=53)
    )

    result = parser.parse(packet)

    assert result.transport_protocol == "UDP"
    assert result.source_port == 53000
    assert result.destination_port == 53
    assert result.tcp_flags == ()


def test_parses_ipv4_icmp(parser):
    packet = (
        Ether()
        / IP(src="192.168.1.5", dst="192.168.1.1")
        / ICMP()
    )

    result = parser.parse(packet)

    assert result.transport_protocol == "ICMP"
    assert result.source_port is None
    assert result.destination_port is None


def test_parses_ipv6_tcp(parser):
    packet = (
        Ether()
        / IPv6(src="2001:db8::1", dst="2001:db8::2")
        / TCP(sport=50000, dport=443, flags="A")
    )

    result = parser.parse(packet)

    assert result.source_ip == "2001:db8::1"
    assert result.destination_ip == "2001:db8::2"
    assert result.transport_protocol == "TCP"
    assert result.tcp_flags == ("ACK",)


def test_rejects_packet_without_ip_layer(parser):
    packet = Ether() / ARP()

    with pytest.raises(PacketParsingError, match="IPv4 or IPv6"):
        parser.parse(packet)


def test_rejects_non_scapy_packet(parser):
    with pytest.raises(PacketParsingError, match="Scapy Packet"):
        parser.parse("not a packet")


def test_records_packet_length_and_timestamp(parser):
    packet = (
        Ether()
        / IP(src="127.0.0.1", dst="127.0.0.1")
        / TCP(dport=8080)
    )

    result = parser.parse(packet)

    assert result.packet_length == len(packet)
    assert result.timestamp == float(packet.time)

def test_parses_ipv6_icmp(parser):
    packet = (
        Ether()
        / IPv6(src="2001:db8::1", dst="2001:db8::2")
        / ICMPv6EchoRequest()
    )

    result = parser.parse(packet)

    assert result.source_ip == "2001:db8::1"
    assert result.destination_ip == "2001:db8::2"
    assert result.transport_protocol == "ICMP"
    assert result.source_port is None
    assert result.destination_port is None


def test_extracts_tcp_sequence_and_acknowledgment_numbers(parser):
    packet = (
        Ether()
        / IP(src="192.168.1.10", dst="192.168.1.20")
        / TCP(
            sport=50000,
            dport=80,
            seq=123456,
            ack=654321,
            flags="A",
        )
    )

    result = parser.parse(packet)

    assert result.tcp_sequence_number == 123456
    assert result.tcp_acknowledgment_number == 654321


def test_extracts_tcp_payload(parser):
    payload = b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n"

    packet = (
        Ether()
        / IP(src="127.0.0.1", dst="127.0.0.1")
        / TCP(sport=50000, dport=8080, seq=1000, flags="PA")
        / payload
    )

    result = parser.parse(packet)

    assert result.tcp_payload == payload
    assert result.tcp_sequence_number == 1000
    assert result.tcp_flags == ("PSH", "ACK")


def test_tcp_without_payload_returns_empty_bytes(parser):
    packet = (
        Ether()
        / IP(src="127.0.0.1", dst="127.0.0.1")
        / TCP(sport=50000, dport=8080, flags="S")
    )

    result = parser.parse(packet)

    assert result.tcp_payload == b""


def test_non_tcp_packet_has_no_tcp_metadata(parser):
    packet = (
        Ether()
        / IP(src="192.168.1.5", dst="192.168.1.1")
        / UDP(sport=53000, dport=53)
    )

    result = parser.parse(packet)

    assert result.tcp_sequence_number is None
    assert result.tcp_acknowledgment_number is None
    assert result.tcp_payload == b""
