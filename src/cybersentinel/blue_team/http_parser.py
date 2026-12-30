
"""Application-layer HTTP parsing for the Blue Team."""

from dataclasses import dataclass

from scapy.layers.http import HTTP, HTTPRequest, HTTPResponse
from scapy.packet import Packet


class HTTPParsingError(ValueError):
    """Raised when an HTTP packet cannot be parsed."""


@dataclass(frozen=True, slots=True)
class ParsedHTTP:
    """Normalized HTTP information extracted from a packet."""

    is_request: bool
    method: str | None
    path: str | None
    version: str | None
    host: str | None
    status_code: int | None
    reason: str | None


class HTTPParser:
    """Extract HTTP request and response information from Scapy packets."""

    def parse(self, packet: Packet) -> ParsedHTTP:
        """Parse one HTTP packet into normalized observations."""

        if not isinstance(packet, Packet):
            raise HTTPParsingError("Input must be a Scapy Packet.")

        if not packet.haslayer(HTTP):
            raise HTTPParsingError("Packet does not contain an HTTP layer.")

        request = packet.getlayer(HTTPRequest)
        response = packet.getlayer(HTTPResponse)

        if request is not None:
            return self._parse_request(request)

        if response is not None:
            return self._parse_response(response)

        raise HTTPParsingError(
            "HTTP layer does not contain a recognized request or response."
        )

    def parse_bytes(self, data: bytes) -> ParsedHTTP:
        """
        Parse reconstructed HTTP bytes into normalized observations.

        Scapy decodes the raw HTTP message. The existing parse()
        method then extracts its normalized fields.
        """

        if not isinstance(data, bytes):
            raise HTTPParsingError(
                "HTTP input must be bytes."
            )

        if not data:
            raise HTTPParsingError(
                "HTTP input cannot be empty."
            )

        try:
            packet = HTTP(data)
        except Exception as exc:
            raise HTTPParsingError(
                "Could not decode reconstructed HTTP data."
            ) from exc

        return self.parse(packet)

    def _decode(self, value) -> str | None:
        """Decode Scapy HTTP field values safely."""

        if value is None:
            return None

        if isinstance(value, bytes):
            return value.decode("utf-8", errors="replace")

        return str(value)


    def _parse_request(self, request: HTTPRequest) -> ParsedHTTP:
        """Extract explicitly supplied HTTP request fields."""

        method = (
            self._decode(request.Method)
            if "Method" in request.fields
            else None
        )

        path = (
            self._decode(request.Path)
            if "Path" in request.fields
            else None
        )

        version = (
            self._decode(request.Http_Version)
            if "Http_Version" in request.fields
            else None
        )

        host = (
            self._decode(request.Host)
            if "Host" in request.fields
            else None
        )

        return ParsedHTTP(
            is_request=True,
            method=method,
            path=path,
            version=version,
            host=host,
            status_code=None,
            reason=None,
        )

    def _parse_response(self, response: HTTPResponse) -> ParsedHTTP:
        """Extract HTTP response fields."""

        version = self._decode(response.Http_Version)
        status = self._decode(response.Status_Code)
        reason = self._decode(response.Reason_Phrase)

        status_code = None

        if status is not None:
            try:
                status_code = int(status)
            except ValueError as exc:
                raise HTTPParsingError(
                    f"Invalid HTTP status code: {status!r}"
                ) from exc

        if status_code is not None and not 100 <= status_code <= 599:
            raise HTTPParsingError(
                f"HTTP status code outside valid range: {status_code}"
            )

        return ParsedHTTP(
            is_request=False,
            method=None,
            path=None,
            version=version,
            host=None,
            status_code=status_code,
            reason=reason,
        )
