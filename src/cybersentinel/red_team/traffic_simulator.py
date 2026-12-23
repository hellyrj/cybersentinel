
"""Generate controlled TCP, DNS, and HTTP activity for authorized lab targets."""

from __future__ import annotations

import errno
import http.client
import socket
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import dns.exception
import dns.message
import dns.query
import dns.rcode

from cybersentinel.red_team.models import Scenario, ScenarioProtocol
from cybersentinel.red_team.target_validator import TargetValidator


@dataclass(frozen=True)
class AttemptRecord:
    """Result of one protocol operation."""

    attempt_number: int
    started_at: str
    completed_at: str
    outcome: str
    successful: bool
    details: str


@dataclass(frozen=True)
class SimulationRun:
    """Aggregate result of one controlled simulation.

    successful_send_count represents successful protocol operations,
    not proof that packets were delivered or observed by another system.
    """

    scenario_id: str
    target_ip: str
    target_port: int
    started_at: str
    ended_at: str
    status: str
    attempted_count: int
    successful_send_count: int
    failed_send_count: int
    attempts: tuple[AttemptRecord, ...]


class TrafficSimulator:
    """Execute bounded protocol activity against explicitly authorized targets."""

    OPERATION_TIMEOUT_SECONDS = 2.0
    MAX_DIAGNOSTIC_LENGTH = 200

    def __init__(
        self,
        target_validator: TargetValidator | None = None,
    ) -> None:
        self.target_validator = target_validator or TargetValidator()

    def run(
        self,
        scenario: Scenario,
        authorization_path: str | Path,
    ) -> SimulationRun:
        """Execute a scenario after reloading and checking authorization."""

        authorization = self.target_validator.load_authorization(
            authorization_path
        )
        target = self.target_validator.validate(scenario, authorization)

        limits = scenario.execution_limits
        started_at = self._timestamp()
        start_monotonic = time.monotonic()

        attempts: list[AttemptRecord] = []
        successful_count = 0
        failed_count = 0

        for attempt_number in range(1, limits.max_attempts + 1):
            scheduled_offset = (
                (attempt_number - 1) / limits.rate_per_second
            )

            elapsed = time.monotonic() - start_monotonic
            remaining = limits.max_duration_seconds - elapsed

            if remaining <= 0:
                break

            wait_seconds = scheduled_offset - elapsed

            if wait_seconds > 0:
                if wait_seconds >= remaining:
                    break

                time.sleep(wait_seconds)

            elapsed = time.monotonic() - start_monotonic
            remaining = limits.max_duration_seconds - elapsed

            if remaining <= 0:
                break

            timeout = min(
                self.OPERATION_TIMEOUT_SECONDS,
                remaining,
            )

            record = self._execute_attempt(
                scenario=scenario,
                address=target.address,
                attempt_number=attempt_number,
                timeout=timeout,
            )

            attempts.append(record)

            if record.successful:
                successful_count += 1
            else:
                failed_count += 1

        ended_at = self._timestamp()
        attempted_count = len(attempts)

        if attempted_count == limits.max_attempts:
            status = "completed"
        elif attempted_count == 0:
            status = "failed"
        else:
            status = "partial"

        return SimulationRun(
            scenario_id=scenario.scenario_id,
            target_ip=target.address,
            target_port=scenario.target_port,
            started_at=started_at,
            ended_at=ended_at,
            status=status,
            attempted_count=attempted_count,
            successful_send_count=successful_count,
            failed_send_count=failed_count,
            attempts=tuple(attempts),
        )

    def _execute_attempt(
        self,
        scenario: Scenario,
        address: str,
        attempt_number: int,
        timeout: float,
    ) -> AttemptRecord:
        """Execute one operation and record expected network failures."""

        started_at = self._timestamp()

        try:
            if scenario.protocol == ScenarioProtocol.TCP:
                outcome, successful, details = self._tcp_attempt(
                    address,
                    scenario.target_port,
                    timeout,
                )

            elif scenario.protocol == ScenarioProtocol.DNS:
                if scenario.query is None:
                    raise ValueError(
                        "DNS scenario has no query configuration."
                    )

                outcome, successful, details = self._dns_attempt(
                    address,
                    scenario.target_port,
                    scenario.query.name,
                    scenario.query.record_type,
                    timeout,
                )

            elif scenario.protocol == ScenarioProtocol.HTTP:
                if scenario.request is None:
                    raise ValueError(
                        "HTTP scenario has no request configuration."
                    )

                outcome, successful, details = self._http_attempt(
                    address,
                    scenario.target_port,
                    scenario.request.method,
                    scenario.request.path,
                    timeout,
                )

            else:
                raise ValueError(
                    f"Unsupported protocol: {scenario.protocol}"
                )

        except (
            OSError,
            http.client.HTTPException,
            dns.exception.DNSException,
        ) as exc:
            outcome = "error"
            successful = False
            details = self._safe_error(exc)

        return AttemptRecord(
            attempt_number=attempt_number,
            started_at=started_at,
            completed_at=self._timestamp(),
            outcome=outcome,
            successful=successful,
            details=details[: self.MAX_DIAGNOSTIC_LENGTH],
        )

    @staticmethod
    def _tcp_attempt(
        address: str,
        port: int,
        timeout: float,
    ) -> tuple[str, bool, str]:
        """Attempt one TCP connection."""

        with socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM,
        ) as connection:
            connection.settimeout(timeout)
            result = connection.connect_ex((address, port))

        if result == 0:
            return (
                "connected",
                True,
                "TCP connection established.",
            )

        if result == errno.ECONNREFUSED:
            return (
                "connection_refused",
                False,
                "Target refused the connection.",
            )

        if result in (
            errno.ETIMEDOUT,
            errno.EHOSTUNREACH,
            errno.ENETUNREACH,
        ):
            return (
                "connection_failed",
                False,
                f"Connection failed (errno {result}).",
            )

        return (
            "connection_error",
            False,
            f"TCP operation failed (errno {result}).",
        )

    @staticmethod
    def _dns_attempt(
        address: str,
        port: int,
        query_name: str,
        record_type: str,
        timeout: float,
    ) -> tuple[str, bool, str]:
        """Send one DNS query to the explicitly authorized DNS server."""

        query = dns.message.make_query(
            query_name,
            record_type,
        )

        response = dns.query.udp(
            query,
            address,
            port=port,
            timeout=timeout,
        )

        response_code = dns.rcode.to_text(response.rcode())

        return (
            "response_received",
            True,
            f"DNS response received: {response_code}.",
        )

    @staticmethod
    def _http_attempt(
        address: str,
        port: int,
        method: str,
        path: str,
        timeout: float,
    ) -> tuple[str, bool, str]:
        """Send one HTTP request without following redirects or reading a body."""

        connection = http.client.HTTPConnection(
            address,
            port,
            timeout=timeout,
        )

        try:
            connection.request(method, path)
            response = connection.getresponse()

            return (
                "response_received",
                True,
                f"HTTP response received: status {response.status}.",
            )
        finally:
            connection.close()

    @staticmethod
    def _timestamp() -> str:
        """Return a UTC ISO 8601 timestamp."""

        return (
            datetime.now(timezone.utc)
            .isoformat(timespec="milliseconds")
            .replace("+00:00", "Z")
        )

    @staticmethod
    def _safe_error(exc: Exception) -> str:
        """Return a bounded diagnostic without exposing arbitrary payloads."""

        if isinstance(exc, (socket.timeout, TimeoutError)):
            return "Operation timed out."

        if isinstance(exc, http.client.HTTPException):
            return (
                f"HTTP operation failed: {type(exc).__name__}."
            )

        if isinstance(exc, dns.exception.DNSException):
            return (
                f"DNS operation failed: {type(exc).__name__}."
            )

        if isinstance(exc, OSError):
            return (
                f"Network operation failed: {type(exc).__name__}."
            )

        return f"Operation failed: {type(exc).__name__}."
