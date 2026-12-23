
import pytest

from cybersentinel.red_team.scenario_manager import ScenarioManager
from cybersentinel.red_team.target_validator import (
    TargetAuthorizationError,
    TargetValidator,
)


@pytest.fixture
def validator():
    return TargetValidator()


@pytest.fixture
def authorization_data():
    return {
        "config_version": "1.0",
        "targets": [
            {
                "target_id": "local-lab",
                "description": "Local test target",
                "address": "127.0.0.1",
                "allowed_services": [
                    {
                        "protocol": "TCP",
                        "ports": [8080],
                    },
                    {
                        "protocol": "UDP",
                        "ports": [53535],
                    },
                ],
            }
        ],
    }


@pytest.fixture
def authorization(validator, authorization_data):
    return validator.from_dict(authorization_data)


def make_scenario(protocol="TCP", port=8080, target_id="local-lab"):
    data = {
        "schema_version": "1.0",
        "scenario_id": "TS-01",
        "name": "Authorization test",
        "description": "Test scenario.",
        "protocol": protocol,
        "activity_type": {
            "TCP": "connection_attempts",
            "DNS": "dns_queries",
            "HTTP": "http_requests",
        }[protocol],
        "target_id": target_id,
        "target_port": port,
        "execution_limits": {
            "max_attempts": 5,
            "rate_per_second": 1,
            "max_duration_seconds": 10,
        },
    }

    if protocol == "DNS":
        data["query"] = {
            "name": "test.example",
            "record_type": "A",
        }

    if protocol == "HTTP":
        data["request"] = {
            "method": "GET",
            "path": "/health",
        }

    return ScenarioManager().from_dict(data)


def test_authorizes_valid_tcp_target(validator, authorization):
    scenario = make_scenario()

    target = validator.validate(scenario, authorization)

    assert target.target_id == "local-lab"
    assert target.address == "127.0.0.1"


def test_authorizes_valid_dns_target(validator, authorization):
    scenario = make_scenario("DNS", 53535)

    target = validator.validate(scenario, authorization)

    assert target.address == "127.0.0.1"


def test_authorizes_valid_http_target(validator, authorization):
    scenario = make_scenario("HTTP", 8080)

    target = validator.validate(scenario, authorization)

    assert target.target_id == "local-lab"


def test_rejects_unauthorized_target_id(validator, authorization):
    scenario = make_scenario(target_id="unknown-target")

    with pytest.raises(TargetAuthorizationError):
        validator.validate(scenario, authorization)


def test_rejects_unauthorized_port(validator, authorization):
    scenario = make_scenario(port=9999)

    with pytest.raises(TargetAuthorizationError):
        validator.validate(scenario, authorization)


def test_rejects_wrong_transport_protocol(validator, authorization):
    # DNS uses UDP, but this authorization only permits TCP on port 8080.
    scenario = make_scenario("DNS", 8080)

    with pytest.raises(TargetAuthorizationError):
        validator.validate(scenario, authorization)


@pytest.mark.parametrize(
    "address",
    [
        "8.8.8.8",
        "1.1.1.1",
        "203.0.113.10",
        "0.0.0.0",
        "224.0.0.1",
        "169.254.1.1",
        "::1",
        "invalid-address",
    ],
)
def test_rejects_non_lab_addresses(
    validator,
    authorization_data,
    address,
):
    authorization_data["targets"][0]["address"] = address

    with pytest.raises(TargetAuthorizationError):
        validator.from_dict(authorization_data)


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "10.0.0.5",
        "172.16.0.5",
        "192.168.1.10",
    ],
)
def test_accepts_permitted_ipv4_ranges(
    validator,
    authorization_data,
    address,
):
    authorization_data["targets"][0]["address"] = address

    authorization = validator.from_dict(authorization_data)

    assert authorization.targets[0].address == address


def test_rejects_duplicate_target_ids(validator, authorization_data):
    duplicate = authorization_data["targets"][0].copy()
    authorization_data["targets"].append(duplicate)

    with pytest.raises(TargetAuthorizationError):
        validator.from_dict(authorization_data)


def test_rejects_invalid_port_in_authorization(
    validator,
    authorization_data,
):
    authorization_data["targets"][0]["allowed_services"][0]["ports"] = [
        8080,
        70000,
    ]

    with pytest.raises(TargetAuthorizationError):
        validator.from_dict(authorization_data)


def test_rejects_empty_target_list(validator):
    data = {
        "config_version": "1.0",
        "targets": [],
    }

    with pytest.raises(TargetAuthorizationError):
        validator.from_dict(data)


def test_rejects_unknown_authorization_field(
    validator,
    authorization_data,
):
    authorization_data["unexpected"] = True

    with pytest.raises(TargetAuthorizationError):
        validator.from_dict(authorization_data)
