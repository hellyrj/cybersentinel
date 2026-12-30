
import pytest

from cybersentinel.blue_team.http_stream_parser import (
    HTTPStreamError,
    HTTPStreamParser,
)


def test_extracts_complete_http_request():
    parser = HTTPStreamParser()

    messages = parser.feed(
        b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n"
    )

    assert len(messages) == 1
    assert messages[0].is_request is True
    assert messages[0].raw.startswith(b"GET /health")


def test_waits_for_split_http_header():
    parser = HTTPStreamParser()

    first = parser.feed(b"GET /health HTTP/1.1\r\nHost:")
    second = parser.feed(b" localhost\r\n\r\n")

    assert first == []
    assert len(second) == 1


def test_waits_for_complete_content_length_body():
    parser = HTTPStreamParser()

    first = parser.feed(
        b"POST /data HTTP/1.1\r\n"
        b"Content-Length: 5\r\n\r\n"
        b"he"
    )

    second = parser.feed(b"llo")

    assert first == []
    assert len(second) == 1
    assert second[0].raw.endswith(b"hello")


def test_extracts_multiple_messages():
    parser = HTTPStreamParser()

    messages = parser.feed(
        b"GET /one HTTP/1.1\r\nHost: localhost\r\n\r\n"
        b"GET /two HTTP/1.1\r\nHost: localhost\r\n\r\n"
    )

    assert len(messages) == 2
    assert b"/one" in messages[0].raw
    assert b"/two" in messages[1].raw


def test_extracts_chunked_response():
    parser = HTTPStreamParser()

    messages = parser.feed(
        b"HTTP/1.1 200 OK\r\n"
        b"Transfer-Encoding: chunked\r\n\r\n"
        b"2\r\nOK\r\n"
        b"0\r\n\r\n"
    )

    assert len(messages) == 1
    assert messages[0].is_request is False


def test_waits_for_incomplete_chunked_body():
    parser = HTTPStreamParser()

    first = parser.feed(
        b"HTTP/1.1 200 OK\r\n"
        b"Transfer-Encoding: chunked\r\n\r\n"
        b"2\r\nO"
    )

    second = parser.feed(b"K\r\n0\r\n\r\n")

    assert first == []
    assert len(second) == 1


def test_rejects_conflicting_content_lengths():
    parser = HTTPStreamParser()

    with pytest.raises(HTTPStreamError, match="Conflicting"):
        parser.feed(
            b"POST / HTTP/1.1\r\n"
            b"Content-Length: 2\r\n"
            b"Content-Length: 3\r\n\r\n"
        )


def test_rejects_buffer_overflow():
    parser = HTTPStreamParser(max_buffered_bytes=32)

    with pytest.raises(HTTPStreamError, match="buffer limit"):
        parser.feed(b"A" * 33)


def test_rejects_header_overflow():
    parser = HTTPStreamParser(
        max_buffered_bytes=128,
        max_header_bytes=32,
    )

    with pytest.raises(HTTPStreamError, match="header limit"):
        parser.feed(b"A" * 33)


def test_rejects_non_bytes_input():
    parser = HTTPStreamParser()

    with pytest.raises(HTTPStreamError, match="must be bytes"):
        parser.feed("GET / HTTP/1.1")


def test_rejects_malformed_http_start_line():
    parser = HTTPStreamParser()

    with pytest.raises(HTTPStreamError, match="start line"):
        parser.feed(b"THIS IS INVALID\r\n\r\n")


def test_rejects_transfer_encoding_with_content_length():
    parser = HTTPStreamParser()

    message = (
        b"POST / HTTP/1.1\r\n"
        b"Host: localhost\r\n"
        b"Transfer-Encoding: chunked\r\n"
        b"Content-Length: 5\r\n"
        b"\r\n"
        b"0\r\n\r\n"
    )

    with pytest.raises(HTTPStreamError):
        parser.feed(message)


def test_rejects_unsupported_transfer_encoding():
    parser = HTTPStreamParser()

    message = (
        b"POST / HTTP/1.1\r\n"
        b"Host: localhost\r\n"
        b"Transfer-Encoding: gzip\r\n"
        b"\r\n"
    )

    with pytest.raises(HTTPStreamError):
        parser.feed(message)