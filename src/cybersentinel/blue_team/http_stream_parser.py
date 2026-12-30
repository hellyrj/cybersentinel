
"""Bounded HTTP/1.x message framing for reconstructed TCP streams."""

from dataclasses import dataclass


class HTTPStreamError(ValueError):
    """Raised when HTTP stream framing cannot proceed safely."""


@dataclass(frozen=True, slots=True)
class HTTPMessage:
    """One complete HTTP/1.x message."""

    raw: bytes
    is_request: bool


class HTTPStreamParser:
    """Extract complete HTTP messages from an incremental TCP byte stream."""

    def __init__(
        self,
        max_buffered_bytes: int = 1_048_576,
        max_header_bytes: int | None = None,
    ) -> None:
        if max_buffered_bytes < 1:
            raise ValueError("Maximum buffer size must be positive.")

        if max_header_bytes is None:
            max_header_bytes = min(65_536, max_buffered_bytes)

        if max_header_bytes < 1:
            raise ValueError("Maximum header size must be positive.")

        if max_header_bytes > max_buffered_bytes:
            raise ValueError(
                "Maximum header size cannot exceed maximum buffer size."
            )

        self.max_buffered_bytes = max_buffered_bytes
        self.max_header_bytes = max_header_bytes
        self._buffer = bytearray()
    @property
    def buffered_bytes(self) -> int:
        """Return the number of bytes currently buffered."""

        return len(self._buffer)

    def feed(self, data: bytes) -> list[HTTPMessage]:
        """Add bytes and extract all complete HTTP messages."""

        if not isinstance(data, bytes):
            raise HTTPStreamError("Input must be bytes.")

        if len(self._buffer) + len(data) > self.max_buffered_bytes:
            raise HTTPStreamError("HTTP stream buffer limit exceeded.")

        self._buffer.extend(data)
        messages: list[HTTPMessage] = []

        while self._buffer:
            boundary = self._buffer.find(b"\r\n\r\n")

            if boundary == -1:
                if len(self._buffer) > self.max_header_bytes:
                    raise HTTPStreamError("HTTP header limit exceeded.")
                break

            header_end = boundary + 4

            if header_end > self.max_header_bytes:
                raise HTTPStreamError("HTTP header limit exceeded.")

            header = bytes(self._buffer[:boundary])

            is_request = self._is_request(header)
            headers = self._parse_headers(header)

            transfer_encoding = headers.get("transfer-encoding", "")
            content_length = headers.get("content-length")

            # Reject ambiguous message framing.
            if transfer_encoding and content_length is not None:
                raise HTTPStreamError(
                    "A message cannot contain both "
                    "Transfer-Encoding and Content-Length."
                )

            if transfer_encoding:
                codings = [
                    coding.strip().lower()
                    for coding in transfer_encoding.split(",")
                ]

                # Only chunked transfer encoding is supported.
                if codings != ["chunked"]:
                    raise HTTPStreamError(
                        "Unsupported Transfer-Encoding."
                    )

                message_end = self._chunked_message_end(header_end)

                if message_end is None:
                    break

            elif content_length is not None:
                body_length = self._parse_content_length(content_length)

                message_end = header_end + body_length

                if message_end > self.max_buffered_bytes:
                    raise HTTPStreamError(
                        "HTTP message exceeds maximum buffer size."
                    )

                if len(self._buffer) < message_end:
                    break

            else:
                # No body framing header: treat the message as bodyless.
                message_end = header_end

            raw = bytes(self._buffer[:message_end])

            messages.append(
                HTTPMessage(
                    raw=raw,
                    is_request=is_request,
                )
            )

            del self._buffer[:message_end]

        return messages
    @staticmethod
    def _is_request(header: bytes) -> bool:
        """Determine whether the start line represents an HTTP request."""

        lines = header.split(b"\r\n")

        if not lines or not lines[0]:
            raise HTTPStreamError("HTTP start line is missing.")

        parts = lines[0].split()

        # HTTP response: HTTP/version status-code reason
        if parts[0].startswith(b"HTTP/"):
            if len(parts) < 2:
                raise HTTPStreamError("Invalid HTTP response start line.")

            if not parts[1].isdigit():
                raise HTTPStreamError("Invalid HTTP response status.")

            status_code = int(parts[1])

            if not 100 <= status_code <= 599:
                raise HTTPStreamError("Invalid HTTP response status.")

            return False

        # HTTP request: method target HTTP/version
        if len(parts) != 3 or not parts[2].startswith(b"HTTP/"):
            raise HTTPStreamError("Invalid HTTP request start line.")

        return True
    @staticmethod
    def _parse_headers(header: bytes) -> dict[str, str]:
        """Parse HTTP headers, rejecting malformed or conflicting lengths."""

        lines = header.split(b"\r\n")
        result: dict[str, str] = {}

        for line in lines[1:]:
            if not line or line[:1] in (b" ", b"\t") or b":" not in line:
                raise HTTPStreamError("Malformed HTTP header.")

            name, value = line.split(b":", 1)

            try:
                key = name.decode("ascii").strip().lower()
                decoded_value = value.decode("latin-1").strip()
            except UnicodeDecodeError as exc:
                raise HTTPStreamError("Invalid HTTP header encoding.") from exc

            if not key or any(char.isspace() for char in key):
                raise HTTPStreamError("Invalid HTTP header name.")

            if key in result and key != "content-length":
                result[key] += "," + decoded_value
            elif key == "content-length" and key in result:
                if result[key] != decoded_value:
                    raise HTTPStreamError(
                        "Conflicting Content-Length headers."
                    )
            else:
                result[key] = decoded_value

        return result

    @staticmethod
    def _parse_content_length(value: str) -> int:
        """Validate and return a non-negative Content-Length."""

        if not value.isascii() or not value.isdecimal():
            raise HTTPStreamError("Invalid Content-Length.")

        return int(value)

    def _chunked_message_end(self, offset: int) -> int | None:
        """Find the end of a chunked body, returning None if incomplete."""

        position = offset

        while True:
            line_end = self._buffer.find(b"\r\n", position)

            if line_end == -1:
                return None

            size_line = bytes(self._buffer[position:line_end])
            size_token = size_line.split(b";", 1)[0].strip()

            try:
                chunk_size = int(size_token, 16)
            except ValueError as exc:
                raise HTTPStreamError("Invalid chunk size.") from exc

            if chunk_size < 0:
                raise HTTPStreamError("Negative chunk size.")

            position = line_end + 2

            if chunk_size == 0:
                trailer_end = self._buffer.find(b"\r\n\r\n", position)

                if trailer_end != -1:
                    return trailer_end + 4

                if self._buffer[position:position + 2] == b"\r\n":
                    return position + 2

                return None

            chunk_end = position + chunk_size

            if chunk_end + 2 > len(self._buffer):
                return None

            if self._buffer[chunk_end:chunk_end + 2] != b"\r\n":
                raise HTTPStreamError("Malformed chunk terminator.")

            position = chunk_end + 2
