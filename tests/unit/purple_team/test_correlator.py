
"""Unit tests for Red Team simulation and Blue Team event correlation."""

from datetime import datetime, timezone
from uuid import uuid4

import pytest

from cybersentinel.purple_team.correlator import (
    CorrelationError,
    SimulationCorrelator,
)


def make_simulation(
    protocol="TCP",
    started_at="2026-12-31T10:00:00Z",
    ended_at="2026-12-31T10:00:10Z",
    attempted_count=3,
):
    """Create a valid simulation manifest for testing."""

    return {
        "schema_version": "1.0",
        "simulation_id": str(uuid4()),
        "scenario_id": "TS-01" if protocol == "TCP" else (
            "TS-02" if protocol == "DNS" else "TS-03"
        ),
        "scenario_name": f"{protocol} test scenario",
        "protocol": protocol,
        "target": {
            "ip": "127.0.0.1",
            "port": 8080 if protocol != "DNS" else 53535,
        },
        "started_at": started_at,
        "ended_at": ended_at,
        "status": "completed",
        "statistics": {
            "attempted_count": attempted_count,
            "successful_send_count": attempted_count,
            "failed_send_count": 0,
        },
    }


def make_event(
    protocol="TCP",
    source_port=50000,
    destination_ip="127.0.0.1",
    destination_port=None,
    observed_at="2026-12-31T10:00:05Z",
    tcp_flags=None,
):
    """Create a valid network event for testing."""

    if destination_port is None:
        destination_port = 53535 if protocol == "DNS" else 8080

    if protocol == "TCP":
        transport = "TCP"
        application = None
        event_type = "tcp_packet"
        metadata = {
            "tcp_flags": tcp_flags if tcp_flags is not None else ["SYN"]
        }

    elif protocol == "DNS":
        transport = "UDP"
        application = "DNS"
        event_type = "dns_query"
        metadata = {
            "dns_query_name": "example.test",
            "dns_query_type": "A",
        }

    else:
        transport = "TCP"
        application = "HTTP"
        event_type = "http_request"
        metadata = {
            "http_method": "GET",
            "http_path": "/",
        }

    return {
        "schema_version": "1.0",
        "event_id": str(uuid4()),
        "capture_session_id": str(uuid4()),
        "observed_at": observed_at,
        "source": {
            "ip": "127.0.0.1",
            "port": source_port,
        },
        "destination": {
            "ip": destination_ip,
            "port": destination_port,
        },
        "transport_protocol": transport,
        "application_protocol": application,
        "event_type": event_type,
        "protocol_metadata": metadata,
    }


class TestSimulationCorrelator:
    """Tests for SimulationCorrelator."""

    def setup_method(self):
        self.correlator = SimulationCorrelator()

    def test_matches_tcp_initial_syn(self):
        simulation = make_simulation(protocol="TCP")
        event = make_event(protocol="TCP")

        result = self.correlator.correlate(simulation, [event])

        assert result.simulation_id == simulation["simulation_id"]
        assert result.observed_count == 1
        assert result.event_ids == (event["event_id"],)

    def test_matches_dns_query(self):
        simulation = make_simulation(protocol="DNS")
        event = make_event(protocol="DNS")

        result = self.correlator.correlate(simulation, [event])

        assert result.observed_count == 1
        assert result.event_ids == (event["event_id"],)

    def test_matches_http_request(self):
        simulation = make_simulation(protocol="HTTP")
        event = make_event(protocol="HTTP")

        result = self.correlator.correlate(simulation, [event])

        assert result.observed_count == 1
        assert result.event_ids == (event["event_id"],)

    def test_ignores_event_for_different_destination_ip(self):
        simulation = make_simulation()
        event = make_event(destination_ip="192.168.1.10")

        result = self.correlator.correlate(simulation, [event])

        assert result.observed_count == 0

    def test_ignores_event_for_different_destination_port(self):
        simulation = make_simulation()
        event = make_event(destination_port=9999)

        result = self.correlator.correlate(simulation, [event])

        assert result.observed_count == 0

    def test_ignores_event_outside_simulation_window(self):
        simulation = make_simulation()
        event = make_event(
            observed_at="2026-12-31T10:00:11Z"
        )

        result = self.correlator.correlate(simulation, [event])

        assert result.observed_count == 0

    def test_accepts_event_at_simulation_start_boundary(self):
        simulation = make_simulation()
        event = make_event(
            observed_at="2026-12-31T10:00:00Z"
        )

        result = self.correlator.correlate(simulation, [event])

        assert result.observed_count == 1

    def test_accepts_event_at_simulation_end_boundary(self):
        simulation = make_simulation()
        event = make_event(
            observed_at="2026-12-31T10:00:10Z"
        )

        result = self.correlator.correlate(simulation, [event])

        assert result.observed_count == 1

    def test_ignores_tcp_syn_ack(self):
        simulation = make_simulation(protocol="TCP")
        event = make_event(
            protocol="TCP",
            tcp_flags=["SYN", "ACK"],
        )

        result = self.correlator.correlate(simulation, [event])

        assert result.observed_count == 0

    def test_ignores_tcp_ack_without_syn(self):
        simulation = make_simulation(protocol="TCP")
        event = make_event(
            protocol="TCP",
            tcp_flags=["ACK"],
        )

        result = self.correlator.correlate(simulation, [event])

        assert result.observed_count == 0

    def test_deduplicates_events_from_same_source_socket(self):
        simulation = make_simulation()

        first = make_event(source_port=50000)
        second = make_event(source_port=50000)

        result = self.correlator.correlate(
            simulation,
            [first, second],
        )

        assert result.observed_count == 1
        assert result.event_ids == (first["event_id"],)

    def test_counts_distinct_source_sockets_separately(self):
        simulation = make_simulation()

        events = [
            make_event(source_port=50000),
            make_event(source_port=50001),
            make_event(source_port=50002),
        ]

        result = self.correlator.correlate(simulation, events)

        assert result.observed_count == 3
        assert len(result.event_ids) == 3

    def test_ignores_event_without_source_port(self):
        simulation = make_simulation()
        event = make_event()
        event["source"].pop("port")

        result = self.correlator.correlate(simulation, [event])

        assert result.observed_count == 0

    def test_rejects_invalid_simulation(self):
        simulation = make_simulation()
        simulation["protocol"] = "INVALID"

        with pytest.raises(CorrelationError):
            self.correlator.correlate(simulation, [])

    def test_rejects_invalid_event(self):
        simulation = make_simulation()
        event = make_event()
        event.pop("event_id")

        with pytest.raises(CorrelationError):
            self.correlator.correlate(simulation, [event])

    def test_rejects_events_that_are_not_a_sequence(self):
        simulation = make_simulation()

        with pytest.raises(CorrelationError):
            self.correlator.correlate(simulation, "not events")

    def test_rejects_end_time_before_start_time(self):
        simulation = make_simulation(
            started_at="2026-12-31T10:00:10Z",
            ended_at="2026-12-31T10:00:00Z",
        )

        with pytest.raises(CorrelationError):
            self.correlator.correlate(simulation, [])
