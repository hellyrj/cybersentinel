"""Tests for normalized network event construction."""

from types import SimpleNamespace
from uuid import UUID

import pytest

from cybersentinel.blue_team.network_event_builder import (
    NetworkEventBuildError,
    NetworkEventBuilder,
)
from cybersentinel.blue_team.packet_processor import (
    HTTPObservation,
    PacketProcessingResult,
)
from cybersentinel.blue_team.protocol_parser import ParsedPacket


CAPTURE_SESSION_ID = "12345678-1234-5678-1234-567812345678"
PACKET_TIMESTAMP = 1_700_000_000.0
PROCESSED_AT = 1_700_000_010.0


@pytest.fixture
def builder():
    return NetworkEventBuilder()


@pytest.fixture
def tcp_packet():
    return ParsedPacket(
        source_mac="aa:bb:cc:dd:ee:ff",
        destination_mac="11:22:33:44:55:66",
        source_ip="192.168.1.10",
        destination_ip="192.168.1.20",
        transport_protocol="TCP",
        source_port=51514,
        destination_port=8080,
        tcp_flags=("SYN", "ACK"),
        tcp_sequence_number=1000,
        tcp_acknowledgment_number=2000,
        tcp_payload=b"",
        packet_length=60,
        timestamp=PACKET_TIMESTAMP,
    )


@pytest.fixture
def udp_packet():
    return ParsedPacket(
        source_mac=None,
        destination_mac=None,
        source_ip="192.168.1.10",
        destination_ip="8.8.8.8",
        transport_protocol="UDP",
        source_port=53000,
        destination_port=53,
        tcp_flags=(),
        tcp_sequence_number=None,
        tcp_acknowledgment_number=None,
        tcp_payload=b"",
        packet_length=72,
        timestamp=PACKET_TIMESTAMP,
    )


def test_builds_tcp_event(builder, tcp_packet):
    result = PacketProcessingResult(parsed_packet=tcp_packet)

    events = builder.build(
        result,
        CAPTURE_SESSION_ID,
        processed_at=PROCESSED_AT,
    )

    assert len(events) == 1

    event = events[0]

    assert event["event_type"] == "tcp_packet"
    assert event["transport_protocol"] == "TCP"
    assert event["source"]["ip"] == "192.168.1.10"
    assert event["source"]["port"] == 51514
    assert event["destination"]["ip"] == "192.168.1.20"
    assert event["destination"]["port"] == 8080
    assert event["protocol_metadata"]["tcp_flags"] == ["SYN", "ACK"]
    assert event["processing_status"] == "processed"


def test_builds_udp_event(builder, udp_packet):
    result = PacketProcessingResult(parsed_packet=udp_packet)

    events = builder.build(
        result,
        CAPTURE_SESSION_ID,
        processed_at=PROCESSED_AT,
    )

    assert len(events) == 1

    event = events[0]

    assert event["event_type"] == "udp_packet"
    assert event["transport_protocol"] == "UDP"
    assert event["source"]["port"] == 53000
    assert event["destination"]["port"] == 53
    assert "protocol_metadata" not in event


def test_builds_dns_query_event(builder, udp_packet):
    dns = SimpleNamespace(
        is_response=False,
        questions=(
            SimpleNamespace(
                query_name="example.com",
                query_type="A",
            ),
        ),
        response_code=None,
    )

    result = PacketProcessingResult(
        parsed_packet=udp_packet,
        dns=dns,
    )

    events = builder.build(
        result,
        CAPTURE_SESSION_ID,
        processed_at=PROCESSED_AT,
    )

    assert len(events) == 1

    event = events[0]

    assert event["event_type"] == "dns_query"
    assert event["application_protocol"] == "DNS"
    assert event["protocol_metadata"] == {
        "dns_query_name": "example.com",
        "dns_query_type": "A",
    }


def test_builds_dns_response_event(builder, udp_packet):
    dns = SimpleNamespace(
        is_response=True,
        questions=(
            SimpleNamespace(
                query_name="example.com",
                query_type="A",
            ),
        ),
        response_code="NOERROR",
    )

    result = PacketProcessingResult(
        parsed_packet=udp_packet,
        dns=dns,
    )

    events = builder.build(
        result,
        CAPTURE_SESSION_ID,
        processed_at=PROCESSED_AT,
    )

    assert len(events) == 1

    event = events[0]

    assert event["event_type"] == "udp_packet"
    assert event["application_protocol"] == "DNS"
    assert event["protocol_metadata"] == {
        "dns_response_code": "NOERROR",
        "dns_query_name": "example.com",
        "dns_query_type": "A",
    }


def test_builds_one_event_per_dns_question(builder, udp_packet):
    dns = SimpleNamespace(
        is_response=False,
        questions=(
            SimpleNamespace(
                query_name="example.com",
                query_type="A",
            ),
            SimpleNamespace(
                query_name="example.org",
                query_type="AAAA",
            ),
        ),
        response_code=None,
    )

    result = PacketProcessingResult(
        parsed_packet=udp_packet,
        dns=dns,
    )

    events = builder.build(
        result,
        CAPTURE_SESSION_ID,
        processed_at=PROCESSED_AT,
    )

    assert len(events) == 2

    assert events[0]["protocol_metadata"] == {
        "dns_query_name": "example.com",
        "dns_query_type": "A",
    }

    assert events[1]["protocol_metadata"] == {
        "dns_query_name": "example.org",
        "dns_query_type": "AAAA",
    }

    assert events[0]["event_id"] != events[1]["event_id"]


def test_builds_http_request_event(builder, tcp_packet):
    parsed_http = SimpleNamespace(
        method="GET",
        path="/health",
    )

    observation = HTTPObservation(
        direction="forward",
        message_is_request=True,
        parsed=parsed_http,
    )

    result = PacketProcessingResult(
        parsed_packet=tcp_packet,
        http_observations=(observation,),
    )

    events = builder.build(
        result,
        CAPTURE_SESSION_ID,
        processed_at=PROCESSED_AT,
    )

    assert len(events) == 1

    event = events[0]

    assert event["event_type"] == "http_request"
    assert event["application_protocol"] == "HTTP"
    assert event["protocol_metadata"] == {
        "http_method": "GET",
        "http_path": "/health",
    }


def test_builds_http_response_event(builder, tcp_packet):
    parsed_http = SimpleNamespace(status_code=200)

    observation = HTTPObservation(
        direction="reverse",
        message_is_request=False,
        parsed=parsed_http,
    )

    result = PacketProcessingResult(
        parsed_packet=tcp_packet,
        http_observations=(observation,),
    )

    events = builder.build(
        result,
        CAPTURE_SESSION_ID,
        processed_at=PROCESSED_AT,
    )

    assert len(events) == 1

    event = events[0]

    assert event["event_type"] == "tcp_packet"
    assert event["application_protocol"] == "HTTP"
    assert event["protocol_metadata"] == {
        "http_status_code": 200,
    }


def test_generates_valid_unique_event_uuids(builder, tcp_packet):
    result = PacketProcessingResult(parsed_packet=tcp_packet)

    events = builder.build(
        result,
        CAPTURE_SESSION_ID,
        processed_at=PROCESSED_AT,
    )

    UUID(events[0]["event_id"])
    UUID(events[0]["capture_session_id"])

    assert events[0]["capture_session_id"] == CAPTURE_SESSION_ID


def test_generates_utc_timestamps(builder, tcp_packet):
    result = PacketProcessingResult(parsed_packet=tcp_packet)

    events = builder.build(
        result,
        CAPTURE_SESSION_ID,
        processed_at=PROCESSED_AT,
    )

    event = events[0]

    assert event["observed_at"].endswith("Z")
    assert event["processed_at"].endswith("Z")


@pytest.mark.parametrize(
    "invalid_timestamp",
    [
        -1,
        float("nan"),
        float("inf"),
        float("-inf"),
    ],
)
def test_rejects_invalid_processed_timestamp(
    builder,
    tcp_packet,
    invalid_timestamp,
):
    result = PacketProcessingResult(parsed_packet=tcp_packet)

    with pytest.raises(NetworkEventBuildError):
        builder.build(
            result,
            CAPTURE_SESSION_ID,
            processed_at=invalid_timestamp,
        )


@pytest.mark.parametrize(
    "invalid_capture_id",
    [
        "",
        "not-a-uuid",
        None,
        123,
    ],
)
def test_rejects_invalid_capture_session_id(
    builder,
    tcp_packet,
    invalid_capture_id,
):
    result = PacketProcessingResult(parsed_packet=tcp_packet)

    with pytest.raises(NetworkEventBuildError):
        builder.build(
            result,
            invalid_capture_id,
            processed_at=PROCESSED_AT,
        )


def test_returns_no_events_when_packet_parsing_failed(builder):
    result = PacketProcessingResult(
        parsed_packet=None,
        errors=("Protocol parsing failed.",),
    )

    events = builder.build(
        result,
        CAPTURE_SESSION_ID,
        processed_at=PROCESSED_AT,
    )

    assert events == ()


def test_marks_event_failed_when_processing_has_errors(
    builder,
    tcp_packet,
):
    result = PacketProcessingResult(
        parsed_packet=tcp_packet,
        errors=("Additional protocol processing failed.",),
    )

    events = builder.build(
        result,
        CAPTURE_SESSION_ID,
        processed_at=PROCESSED_AT,
    )

    assert len(events) == 1
    assert events[0]["processing_status"] == "failed"


def test_rejects_non_processing_result(builder):
    with pytest.raises(NetworkEventBuildError):
        builder.build(
            "not a processing result",
            CAPTURE_SESSION_ID,
            processed_at=PROCESSED_AT,
        )