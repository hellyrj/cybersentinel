#authorizatin boundary 
 #It loads the authorization file and checks:
# 1. Is the destination a permitted IPv4 address?
# 2. Does the target ID exist?
# 3. Is the requested transport protocol authorized?
# 4. Is the requested port explicitly allowed?


import ipaddress
import json
from pathlib import Path
from typing import Any

from cybersentinel.red_team.models import (
    AuthorizationConfig,
    AuthorizedService,
    AuthorizedTarget,
    Scenario,
    ScenarioProtocol,
    TransportProtocol,
)


class TargetAuthorizationError(ValueError):
    """Raised when a target is not authorized."""


class TargetValidator:
    ALLOWED_NETWORKS = (
        ipaddress.ip_network("127.0.0.0/8"),
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"),
    )

    def load_authorization(
        self,
        path: str | Path,
    ) -> AuthorizationConfig:
        """Load and validate the local target authorization file."""
        path = Path(path)

        try:
            with path.open(encoding="utf-8") as file:
                data = json.load(file)
        except FileNotFoundError as exc:
            raise TargetAuthorizationError(
                f"Authorization file not found: {path}"
            ) from exc
        except json.JSONDecodeError as exc:
            raise TargetAuthorizationError(
                f"Invalid authorization JSON: {exc}"
            ) from exc
        except OSError as exc:
            raise TargetAuthorizationError(
                f"Cannot read authorization file: {exc}"
            ) from exc

        return self.from_dict(data)

    def from_dict(self, data: Any) -> AuthorizationConfig:
        if not isinstance(data, dict):
            raise TargetAuthorizationError(
                "Authorization configuration must be an object."
            )

        self._check_fields(data, {"config_version", "targets"})

        version = data["config_version"]

        if version != "1.0":
            raise TargetAuthorizationError(
                "Unsupported authorization configuration version."
            )

        targets_data = data["targets"]

        if not isinstance(targets_data, list) or not targets_data:
            raise TargetAuthorizationError(
                "targets must be a non-empty array."
            )

        targets = []
        seen_ids = set()

        for item in targets_data:
            target = self._parse_target(item)

            if target.target_id in seen_ids:
                raise TargetAuthorizationError(
                    f"Duplicate target ID: {target.target_id}"
                )

            seen_ids.add(target.target_id)
            targets.append(target)

        return AuthorizationConfig(
            config_version=version,
            targets=tuple(targets),
        )

    def _parse_target(self, data: Any) -> AuthorizedTarget:
        if not isinstance(data, dict):
            raise TargetAuthorizationError(
                "Each target must be a JSON object."
            )

        self._check_fields(
            data,
            {
                "target_id",
                "description",
                "address",
                "allowed_services",
            },
        )

        target_id = self._required_string(data, "target_id")
        description = self._required_string(data, "description")
        address = self._required_string(data, "address")

        if not isinstance(data["allowed_services"], list):
            raise TargetAuthorizationError(
                "allowed_services must be an array."
            )

        services = []

        for item in data["allowed_services"]:
            services.append(self._parse_service(item))

        if not services:
            raise TargetAuthorizationError(
                "A target must have at least one authorized service."
            )

        return AuthorizedTarget(
            target_id=target_id,
            description=description,
            address=self._validate_address(address),
            allowed_services=tuple(services),
        )

    def _parse_service(self, data: Any) -> AuthorizedService:
        if not isinstance(data, dict):
            raise TargetAuthorizationError(
                "Each authorized service must be an object."
            )

        self._check_fields(data, {"protocol", "ports"})

        try:
            protocol = TransportProtocol(data["protocol"])
        except (ValueError, TypeError):
            raise TargetAuthorizationError(
                "Unsupported transport protocol."
            ) from None

        ports_data = data["ports"]

        if not isinstance(ports_data, list) or not ports_data:
            raise TargetAuthorizationError(
                "Service ports must be a non-empty array."
            )

        ports = []

        for port in ports_data:
            if (
                isinstance(port, bool)
                or not isinstance(port, int)
                or not 1 <= port <= 65535
            ):
                raise TargetAuthorizationError(
                    f"Invalid authorized port: {port!r}"
                )

            if port in ports:
                raise TargetAuthorizationError(
                    f"Duplicate authorized port: {port}"
                )

            ports.append(port)

        return AuthorizedService(
            protocol=protocol,
            ports=tuple(ports),
        )

    def validate(
        self,
        scenario: Scenario,
        authorization: AuthorizationConfig,
    ) -> AuthorizedTarget:
        """Verify that a scenario can use its configured target."""
        target = next(
            (
                item
                for item in authorization.targets
                if item.target_id == scenario.target_id
            ),
            None,
        )

        if target is None:
            raise TargetAuthorizationError(
                f"Target ID is not authorized: {scenario.target_id}"
            )

        expected_transport = {
            ScenarioProtocol.TCP: TransportProtocol.TCP,
            ScenarioProtocol.DNS: TransportProtocol.UDP,
            ScenarioProtocol.HTTP: TransportProtocol.TCP,
        }[scenario.protocol]

        service_authorized = any(
            service.protocol == expected_transport
            and scenario.target_port in service.ports
            for service in target.allowed_services
        )

        if not service_authorized:
            raise TargetAuthorizationError(
                "The requested transport protocol and port "
                "are not authorized for this target."
            )

        return target

    @classmethod
    def _validate_address(cls, address: str) -> str:
        try:
            parsed = ipaddress.ip_address(address)
        except ValueError:
            raise TargetAuthorizationError(
                f"Invalid IP address: {address}"
            ) from None

        if not isinstance(parsed, ipaddress.IPv4Address):
            raise TargetAuthorizationError(
                "Only IPv4 addresses are supported in v1."
            )

        if not any(parsed in network for network in cls.ALLOWED_NETWORKS):
            raise TargetAuthorizationError(
                f"Address is outside the permitted lab ranges: {address}"
            )

        return str(parsed)

    @staticmethod
    def _required_string(data: dict[str, Any], field: str) -> str:
        value = data.get(field)

        if not isinstance(value, str) or not value.strip():
            raise TargetAuthorizationError(
                f"{field} must be a non-empty string."
            )

        return value.strip()

    @staticmethod
    def _check_fields(
        data: dict[str, Any],
        expected: set[str],
    ) -> None:
        missing = expected - data.keys()
        unknown = data.keys() - expected

        if missing:
            raise TargetAuthorizationError(
                f"Missing fields: {sorted(missing)}"
            )

        if unknown:
            raise TargetAuthorizationError(
                f"Unknown fields: {sorted(unknown)}"
            )
