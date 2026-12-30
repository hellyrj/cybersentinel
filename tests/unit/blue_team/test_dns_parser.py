"""Tests for the Blue Team DNS parser."""

import pytest

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether

from cybersentinel.blue_team.dns_parser import (
    DNSParser,
    DNSParsingError,
)


@pytest.fixture
def parser():
    return DNSParser()


def test_parses_dns_a_query(parser):
    packet = (
        Ether()
        / IP(src="192.168.1.10", dst="8.8.8.8")
        / UDP(sport=53000, dport=53)
        / DNS(
            qr=0,
            qd=DNSQR(qname="Example.COM.", qtype="A"),
        )
    )

    result = parser.parse(packet)

    assert result.is_response is False
    assert len(result.questions) == 1
    assert result.questions[0].query_name == "example.com"
    assert result.questions[0].query_type == "A"
    assert result.response_code is None


def test_parses_dns_aaaa_query(parser):
    packet = DNS(
        qr=0,
        qd=DNSQR(qname="example.com", qtype="AAAA"),
    )

    result = parser.parse(packet)

    assert result.questions[0].query_type == "AAAA"


def test_parses_dns_response(parser):
    packet = (
        Ether()
        / IP(src="8.8.8.8", dst="192.168.1.10")
        / UDP(sport=53, dport=53000)
        / DNS(
            qr=1,
            rcode=0,
            qd=DNSQR(qname="example.com", qtype="A"),
        )
    )

    result = parser.parse(packet)

    assert result.is_response is True
    assert result.response_code == "NOERROR"
    assert result.questions[0].query_name == "example.com"


def test_parses_nxdomain_response(parser):
    packet = DNS(
        qr=1,
        rcode=3,
        qd=DNSQR(qname="missing.example", qtype="A"),
    )

    result = parser.parse(packet)

    assert result.is_response is True
    assert result.response_code == "NXDOMAIN"


def test_parses_multiple_dns_questions(parser):
    questions = (
        DNSQR(qname="example.com", qtype="A")
        / DNSQR(qname="example.org", qtype="AAAA")
    )

    packet = DNS(qr=0, qd=questions)

    result = parser.parse(packet)

    assert len(result.questions) == 2
    assert result.questions[0].query_name == "example.com"
    assert result.questions[0].query_type == "A"
    assert result.questions[1].query_name == "example.org"
    assert result.questions[1].query_type == "AAAA"


def test_handles_unknown_query_type(parser):
    packet = DNS(
        qr=0,
        qd=DNSQR(qname="example.com", qtype=65000),
    )

    result = parser.parse(packet)

    assert result.questions[0].query_type == "TYPE65000"


def test_handles_unknown_response_code(parser):
    packet = DNS(
        qr=1,
        rcode=15,
        qd=DNSQR(qname="example.com"),
    )

    result = parser.parse(packet)

    assert result.response_code == "RCODE15"


def test_parses_response_without_question(parser):
    packet = DNS(qr=1, rcode=0)

    result = parser.parse(packet)

    assert result.is_response is True
    assert result.questions == ()
    assert result.response_code == "NOERROR"


def test_rejects_packet_without_dns_layer(parser):
    packet = (
        Ether()
        / IP(src="192.168.1.10", dst="192.168.1.1")
        / UDP(sport=53000, dport=53)
    )

    with pytest.raises(DNSParsingError, match="DNS layer"):
        parser.parse(packet)


def test_rejects_non_scapy_packet(parser):
    with pytest.raises(DNSParsingError, match="Scapy Packet"):
        parser.parse("not a packet")