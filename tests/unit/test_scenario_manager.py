
import pytest

from cybersentinel.red_team.scenario_manager import (
    ScenarioError,
    ScenarioManager,
)


@pytest.fixture
def manager():
    return ScenarioManager()


def tcp_scenario():
    return {
        "schema_version": "1.0",
        "scenario_id": "TS-01",
        "name": "TCP Connection Attempts",
        "description": "Controlled TCP test.",
        "protocol": "TCP",
        "activity_type": "connection_attempts",
        "target_id": "local-lab",
        "target_port": 8080,
        "execution_limits": {
            "max_attempts": 5,
            "rate_per_second": 1,
            "max_duration_seconds": 10,
        },
    }


def test_valid_tcp_scenario(manager):
    scenario = manager.from_dict(tcp_scenario())

    assert scenario.scenario_id == "TS-01"
    assert scenario.protocol.value == "TCP"
    assert scenario.target_port == 8080


def test_valid_dns_scenario(manager):
    data = tcp_scenario()
    data.update({
        "scenario_id": "TS-02",
        "protocol": "DNS",
        "activity_type": "dns_queries",
        "target_port": 53535,
        "query": {
            "name": "test.example",
            "record_type": "A",
        },
    })

    scenario = manager.from_dict(data)

    assert scenario.protocol.value == "DNS"
    assert scenario.query.name == "test.example"
    assert scenario.query.record_type == "A"


def test_valid_http_scenario(manager):
    data = tcp_scenario()
    data.update({
        "scenario_id": "TS-03",
        "protocol": "HTTP",
        "activity_type": "http_requests",
        "request": {
            "method": "GET",
            "path": "/health",
        },
    })

    scenario = manager.from_dict(data)

    assert scenario.protocol.value == "HTTP"
    assert scenario.request.method == "GET"
    assert scenario.request.path == "/health"


def test_rejects_non_object_scenario(manager):
    with pytest.raises(ScenarioError):
        manager.from_dict([])


def test_rejects_unsupported_protocol(manager):
    data = tcp_scenario()
    data["protocol"] = "ICMP"

    with pytest.raises(ScenarioError):
        manager.from_dict(data)


def test_rejects_missing_required_field(manager):
    data = tcp_scenario()
    del data["target_port"]

    with pytest.raises(ScenarioError):
        manager.from_dict(data)


def test_rejects_unknown_field(manager):
    data = tcp_scenario()
    data["unexpected"] = "value"

    with pytest.raises(ScenarioError):
        manager.from_dict(data)


def test_rejects_invalid_scenario_id(manager):
    data = tcp_scenario()
    data["scenario_id"] = "INVALID-ID"

    with pytest.raises(ScenarioError):
        manager.from_dict(data)


def test_rejects_invalid_target_port(manager):
    data = tcp_scenario()
    data["target_port"] = 70000

    with pytest.raises(ScenarioError):
        manager.from_dict(data)


def test_rejects_boolean_attempt_count(manager):
    data = tcp_scenario()
    data["execution_limits"]["max_attempts"] = True

    with pytest.raises(ScenarioError):
        manager.from_dict(data)


def test_rejects_excessive_attempt_count(manager):
    data = tcp_scenario()
    data["execution_limits"]["max_attempts"] = 101

    with pytest.raises(ScenarioError):
        manager.from_dict(data)


def test_rejects_excessive_rate(manager):
    data = tcp_scenario()
    data["execution_limits"]["rate_per_second"] = 6

    with pytest.raises(ScenarioError):
        manager.from_dict(data)


def test_rejects_excessive_duration(manager):
    data = tcp_scenario()
    data["execution_limits"]["max_duration_seconds"] = 61

    with pytest.raises(ScenarioError):
        manager.from_dict(data)


def test_rejects_wrong_tcp_activity_type(manager):
    data = tcp_scenario()
    data["activity_type"] = "dns_queries"

    with pytest.raises(ScenarioError):
        manager.from_dict(data)


def test_rejects_unsupported_dns_record_type(manager):
    data = tcp_scenario()
    data.update({
        "protocol": "DNS",
        "activity_type": "dns_queries",
        "query": {
            "name": "test.example",
            "record_type": "AAAA",
        },
    })

    with pytest.raises(ScenarioError):
        manager.from_dict(data)


def test_rejects_invalid_dns_name(manager):
    data = tcp_scenario()
    data.update({
        "protocol": "DNS",
        "activity_type": "dns_queries",
        "query": {
            "name": "invalid name!",
            "record_type": "A",
        },
    })

    with pytest.raises(ScenarioError):
        manager.from_dict(data)


def test_rejects_http_method_other_than_get(manager):
    data = tcp_scenario()
    data.update({
        "protocol": "HTTP",
        "activity_type": "http_requests",
        "request": {
            "method": "POST",
            "path": "/health",
        },
    })

    with pytest.raises(ScenarioError):
        manager.from_dict(data)


def test_rejects_invalid_http_path(manager):
    data = tcp_scenario()
    data.update({
        "protocol": "HTTP",
        "activity_type": "http_requests",
        "request": {
            "method": "GET",
            "path": "//example.com",
        },
    })

    with pytest.raises(ScenarioError):
        manager.from_dict(data)
