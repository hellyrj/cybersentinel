
import pytest

from scapy.layers.http import HTTP, HTTPRequest, HTTPResponse
from scapy.packet import Raw

from cybersentinel.blue_team.http_parser import (
    HTTPParser,
    HTTPParsingError,
)


@pytest.fixture
def parser():
    return HTTPParser()


def test_parses_http_get_request(parser):
    packet = (
        HTTP()
        / HTTPRequest(
            Method=b"GET",
            Path=b"/health",
            Http_Version=b"HTTP/1.1",
            Host=b"localhost:8080",
        )
    )

    result = parser.parse(packet)

    assert result.is_request is True
    assert result.method == "GET"
    assert result.path == "/health"
    assert result.version == "HTTP/1.1"
    assert result.host == "localhost:8080"
    assert result.status_code is None


def test_parses_http_post_request(parser):
    packet = (
        HTTP()
        / HTTPRequest(
            Method=b"POST",
            Path=b"/login",
            Http_Version=b"HTTP/1.1",
            Host=b"example.com",
        )
    )

    result = parser.parse(packet)

    assert result.method == "POST"
    assert result.path == "/login"


def test_parses_http_response(parser):
    packet = (
        HTTP()
        / HTTPResponse(
            Http_Version=b"HTTP/1.1",
            Status_Code=b"200",
            Reason_Phrase=b"OK",
        )
    )

    result = parser.parse(packet)

    assert result.is_request is False
    assert result.version == "HTTP/1.1"
    assert result.status_code == 200
    assert result.reason == "OK"


def test_parses_http_not_found_response(parser):
    packet = (
        HTTP()
        / HTTPResponse(
            Http_Version=b"HTTP/1.1",
            Status_Code=b"404",
            Reason_Phrase=b"Not Found",
        )
    )

    result = parser.parse(packet)

    assert result.status_code == 404
    assert result.reason == "Not Found"


def test_handles_missing_optional_request_fields(parser):
    packet = HTTP() / HTTPRequest()

    result = parser.parse(packet)

    assert result.is_request is True
    assert result.method is None
    assert result.path is None
    assert result.host is None


def test_rejects_invalid_status_code(parser):
    packet = (
        HTTP()
        / HTTPResponse(
            Status_Code=b"INVALID",
        )
    )

    with pytest.raises(HTTPParsingError):
        parser.parse(packet)


def test_rejects_out_of_range_status_code(parser):
    packet = (
        HTTP()
        / HTTPResponse(
            Status_Code=b"999",
        )
    )

    with pytest.raises(HTTPParsingError):
        parser.parse(packet)


def test_rejects_packet_without_http_layer(parser):
    packet = Raw(b"not an HTTP packet")

    with pytest.raises(HTTPParsingError):
        parser.parse(packet)


def test_rejects_non_scapy_packet(parser):
    with pytest.raises(HTTPParsingError):
        parser.parse("GET / HTTP/1.1")

def test_parses_reconstructed_http_request_bytes(parser):
    data = (
        b"GET /health HTTP/1.1\r\n"
        b"Host: localhost:8080\r\n"
        b"\r\n"
    )

    result = parser.parse_bytes(data)

    assert result.is_request is True
    assert result.method == "GET"
    assert result.path == "/health"
    assert result.version == "HTTP/1.1"
    assert result.host == "localhost:8080"


def test_parses_reconstructed_http_response_bytes(parser):
    data = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Length: 2\r\n"
        b"\r\n"
        b"OK"
    )

    result = parser.parse_bytes(data)

    assert result.is_request is False
    assert result.version == "HTTP/1.1"
    assert result.status_code == 200
    assert result.reason == "OK"


def test_rejects_non_bytes_http_input(parser):
    with pytest.raises(HTTPParsingError, match="must be bytes"):
        parser.parse_bytes("GET / HTTP/1.1")


def test_rejects_empty_http_input(parser):
    with pytest.raises(HTTPParsingError, match="cannot be empty"):
        parser.parse_bytes(b"")