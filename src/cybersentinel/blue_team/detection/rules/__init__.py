
"""Built-in Blue Team detection rules."""

from cybersentinel.blue_team.detection.rules.dns_burst import DNSBurstRule
from cybersentinel.blue_team.detection.rules.http_request_burst import (
    HTTPRequestBurstRule,
)
from cybersentinel.blue_team.detection.rules.tcp_connection_burst import (
    TCPConnectionBurstRule,
)

__all__ = [
    "DNSBurstRule",
    "HTTPRequestBurstRule",
    "TCPConnectionBurstRule",
]
