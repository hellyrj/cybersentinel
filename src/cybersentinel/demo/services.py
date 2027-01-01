"""Safe localhost-only services used by CyberSentinel demonstrations."""

from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import socketserver
from threading import Thread
from typing import Iterator

import dns.message
import dns.rrset


HOST = "127.0.0.1"
HTTP_PORT = 8080
DNS_PORT = 53535


class DemoHTTPHandler(BaseHTTPRequestHandler):
    """Serve fixed responses without exposing filesystem contents."""

    server_version = "CyberSentinelDemo/1.0"

    def do_GET(self) -> None:
        if self.path not in {"/", "/health"}:
            self.send_error(404)
            return

        body = b"CyberSentinel local demo target is healthy.\n"

        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        """Keep demonstration output quiet."""


class DemoHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


class DemoDNSHandler(socketserver.BaseRequestHandler):
    """Answer controlled DNS requests for the local demonstration."""

    def handle(self) -> None:
        packet, socket = self.request

        try:
            request = dns.message.from_wire(packet)
            response = dns.message.make_response(request)

            for question in request.question:
                if (
                    question.name.to_text().lower() == "test.example."
                    and question.rdtype == 1
                ):
                    response.answer.append(
                        dns.rrset.from_text(
                            "test.example.",
                            60,
                            "IN",
                            "A",
                            "127.0.0.1",
                        )
                    )

            socket.sendto(response.to_wire(), self.client_address)

        except (ValueError, dns.exception.DNSException):
            return


class DemoDNSServer(socketserver.ThreadingUDPServer):
    allow_reuse_address = True
    daemon_threads = True


@contextmanager
def http_demo_service() -> Iterator[None]:
    """Run the fixed-response HTTP service for the duration of a demo."""

    server = DemoHTTPServer((HOST, HTTP_PORT), DemoHTTPHandler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        yield
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


@contextmanager
def dns_demo_service() -> Iterator[None]:
    """Run the controlled DNS responder for the duration of a demo."""

    server = DemoDNSServer((HOST, DNS_PORT), DemoDNSHandler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        yield
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
