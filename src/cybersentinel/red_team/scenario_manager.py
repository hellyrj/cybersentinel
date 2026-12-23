# loads scenario JSONfiles and rejects invalid configurations
import json
import re
from pathlib import Path
from typing import Any

from cybersentinel.red_team.models import (
    DNSQuery,
    ExecutionLimits,
    HTTPRequest,
    Scenario,
    ScenarioProtocol,
)


class ScenarioError(ValueError):
    """Raised when a scenario configuration is invalid."""


class ScenarioManager:
    MAX_ATTEMPTS = 100
    MAX_RATE_PER_SECOND = 5
    MAX_DURATION_SECONDS = 60

    BASE_FIELDS = {
        "schema_version",
        "scenario_id",
        "name",
        "description",
        "protocol",
        "activity_type",
        "target_id",
        "target_port",
        "execution_limits",
    }

    def load_scenario(self, path: str | Path) -> Scenario:
        """Load and validate a scenario JSON file."""
        path = Path(path)

        try:
            with path.open(encoding="utf-8") as file:
                data = json.load(file)
        except FileNotFoundError as exc:
            raise ScenarioError(f"Scenario file not found: {path}") from exc
        except json.JSONDecodeError as exc:
            raise ScenarioError(f"Invalid JSON in {path}: {exc}") from exc
        except OSError as exc:
            raise ScenarioError(f"Cannot read scenario file: {exc}") from exc

        return self.from_dict(data)

    def from_dict(self, data: Any) -> Scenario:
        """Convert a JSON-compatible dictionary into a validated Scenario."""
        if not isinstance(data, dict):
            raise ScenarioError("Scenario must be a JSON object.")

        protocol_value = data.get("protocol")

        try:
            protocol = ScenarioProtocol(protocol_value)
        except (ValueError, TypeError):
            raise ScenarioError(
                f"Unsupported scenario protocol: {protocol_value!r}"
            ) from None

        allowed_fields = set(self.BASE_FIELDS)

        if protocol == ScenarioProtocol.DNS:
            allowed_fields.add("query")
        elif protocol == ScenarioProtocol.HTTP:
            allowed_fields.add("request")

        self._check_fields(data, allowed_fields)

        schema_version = self._required_string(data, "schema_version")
        if schema_version != "1.0":
            raise ScenarioError("Unsupported scenario schema version.")

        scenario_id = self._required_string(data, "scenario_id")
        if not re.fullmatch(r"TS-[0-9]{2,}", scenario_id):
            raise ScenarioError("scenario_id must use the format TS-01.")

        name = self._required_string(data, "name")
        description = self._required_string(data, "description")
        target_id = self._required_string(data, "target_id")

        if not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", target_id):
            raise ScenarioError("target_id contains invalid characters.")

        target_port = self._integer(data, "target_port", 1, 65535)

        limits = self._parse_execution_limits(
            data.get("execution_limits")
        )

        activity_type = self._required_string(data, "activity_type")

        query = None
        request = None

        if protocol == ScenarioProtocol.TCP:
            if activity_type != "connection_attempts":
                raise ScenarioError(
                    "TCP requires activity_type='connection_attempts'."
                )

        elif protocol == ScenarioProtocol.DNS:
            if activity_type != "dns_queries":
                raise ScenarioError(
                    "DNS requires activity_type='dns_queries'."
                )

            query = self._parse_dns_query(data.get("query"))

        elif protocol == ScenarioProtocol.HTTP:
            if activity_type != "http_requests":
                raise ScenarioError(
                    "HTTP requires activity_type='http_requests'."
                )

            request = self._parse_http_request(data.get("request"))

        return Scenario(
            schema_version=schema_version,
            scenario_id=scenario_id,
            name=name,
            description=description,
            protocol=protocol,
            activity_type=activity_type,
            target_id=target_id,
            target_port=target_port,
            execution_limits=limits,
            query=query,
            request=request,
        )

    def _check_fields(
        self,
        data: dict[str, Any],
        allowed_fields: set[str],
    ) -> None:
        missing = allowed_fields - data.keys()
        unknown = data.keys() - allowed_fields

        if missing:
            raise ScenarioError(
                f"Missing required fields: {sorted(missing)}"
            )

        if unknown:
            raise ScenarioError(
                f"Unknown fields: {sorted(unknown)}"
            )

    @staticmethod
    def _required_string(data: dict[str, Any], field: str) -> str:
        value = data.get(field)

        if not isinstance(value, str) or not value.strip():
            raise ScenarioError(f"{field} must be a non-empty string.")

        return value.strip()

    @staticmethod
    def _integer(
        data: dict[str, Any],
        field: str,
        minimum: int,
        maximum: int,
    ) -> int:
        value = data.get(field)

        # bool is a subclass of int in Python, so reject it explicitly.
        if isinstance(value, bool) or not isinstance(value, int):
            raise ScenarioError(f"{field} must be an integer.")

        if not minimum <= value <= maximum:
            raise ScenarioError(
                f"{field} must be between {minimum} and {maximum}."
            )

        return value

    def _parse_execution_limits(self, data: Any) -> ExecutionLimits:
        if not isinstance(data, dict):
            raise ScenarioError("execution_limits must be an object.")

        expected = {
            "max_attempts",
            "rate_per_second",
            "max_duration_seconds",
        }

        self._check_fields(data, expected)

        return ExecutionLimits(
            max_attempts=self._integer(
                data,
                "max_attempts",
                1,
                self.MAX_ATTEMPTS,
            ),
            rate_per_second=self._integer(
                data,
                "rate_per_second",
                1,
                self.MAX_RATE_PER_SECOND,
            ),
            max_duration_seconds=self._integer(
                data,
                "max_duration_seconds",
                1,
                self.MAX_DURATION_SECONDS,
            ),
        )

    def _parse_dns_query(self, data: Any) -> DNSQuery:
        if not isinstance(data, dict):
            raise ScenarioError("DNS query configuration must be an object.")

        self._check_fields(data, {"name", "record_type"})

        name = self._required_string(data, "name").rstrip(".")
        record_type = self._required_string(data, "record_type")

        if len(name) > 253 or not name:
            raise ScenarioError("Invalid DNS query name length.")

        labels = name.split(".")

        if any(
            not re.fullmatch(
                r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?",
                label,
            )
            for label in labels
        ):
            raise ScenarioError("Invalid DNS query name.")

        if record_type != "A":
            raise ScenarioError("Only DNS record type A is supported in v1.")

        return DNSQuery(name=name, record_type=record_type)

    def _parse_http_request(self, data: Any) -> HTTPRequest:
        if not isinstance(data, dict):
            raise ScenarioError("HTTP request configuration must be an object.")

        self._check_fields(data, {"method", "path"})

        method = self._required_string(data, "method")
        path = self._required_string(data, "path")

        if method != "GET":
            raise ScenarioError("Only HTTP GET is supported in v1.")

        if (
            not path.startswith("/")
            or path.startswith("//")
            or len(path) > 256
            or any(ord(char) < 32 or ord(char) == 127 for char in path)
        ):
            raise ScenarioError("Invalid HTTP request path.")

        return HTTPRequest(method=method, path=path)
