# defines the data structures shared by the red team components
from dataclasses import dataclass
from enum import StrEnum


class ScenarioProtocol(StrEnum):
    TCP = "TCP"
    DNS = "DNS"
    HTTP = "HTTP"


class TransportProtocol(StrEnum):
    TCP = "TCP"
    UDP = "UDP"


@dataclass(frozen=True)
class ExecutionLimits:
    max_attempts: int
    rate_per_second: int
    max_duration_seconds: int


@dataclass(frozen=True)
class DNSQuery:
    name: str
    record_type: str


@dataclass(frozen=True)
class HTTPRequest:
    method: str
    path: str


@dataclass(frozen=True)
class Scenario:
    schema_version: str
    scenario_id: str
    name: str
    description: str
    protocol: ScenarioProtocol
    activity_type: str
    target_id: str
    target_port: int
    execution_limits: ExecutionLimits
    query: DNSQuery | None = None
    request: HTTPRequest | None = None


@dataclass(frozen=True)
class AuthorizedService:
    protocol: TransportProtocol
    ports: tuple[int, ...]


@dataclass(frozen=True)
class AuthorizedTarget:
    target_id: str
    description: str
    address: str
    allowed_services: tuple[AuthorizedService, ...]


@dataclass(frozen=True)
class AuthorizationConfig:
    config_version: str
    targets: tuple[AuthorizedTarget, ...]
