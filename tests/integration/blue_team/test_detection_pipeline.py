
"""Integration tests for the Blue Team detection engine."""

from datetime import datetime, timedelta, timezone

from cybersentinel.blue_team.detection.engine import DetectionEngine
from cybersentinel.blue_team.detection.models import DetectionContext
from cybersentinel.blue_team.detection.rules import (
    DNSBurstRule,
    HTTPRequestBurstRule,
    TCPConnectionBurstRule,
)


BASE_TIME = datetime(2026, 12, 30, 10, 0, 0, tzinfo=timezone.utc)


def make_event(
    event_id,
    event_type,
    protocol,
    source_ip,
    seconds=0,
    source_port=None,
    destination_port=None,
    metadata=None,
):
    timestamp = BASE_TIME + timedelta(seconds=seconds)

    source = {"ip": source_ip}
    destination = {"ip": "192.168.1.20"}

    if source_port is not None:
        source["port"] = source_port

    if destination_port is not None:
        destination["port"] = destination_port

    application_protocol = {
        "dns_query": "DNS",
        "http_request": "HTTP",
    }.get(event_type)

    return {
        "schema_version": "1.0",
        "event_id": event_id,
        "capture_session_id": "test-session",
        "observed_at": timestamp.isoformat().replace("+00:00", "Z"),
        "source": source,
        "destination": destination,
        "transport_protocol": protocol,
        "event_type": event_type,
        "application_protocol": application_protocol,
        "protocol_metadata": metadata or {},
    }


def make_context(events):
    return DetectionContext(
        events=events,
        analyzed_at=BASE_TIME + timedelta(seconds=20),
    )


class TestDetectionPipeline:
    def test_detects_dns_tcp_and_http_bursts_together(self):
        engine = DetectionEngine(
            rules=[
                DNSBurstRule(threshold=3, window_seconds=10),
                TCPConnectionBurstRule(threshold=3, window_seconds=10),
                HTTPRequestBurstRule(threshold=3, window_seconds=10),
            ]
        )

        events = []

        # Three DNS queries from one source.
        for index in range(3):
            events.append(
                make_event(
                    event_id=f"dns-{index}",
                    event_type="dns_query",
                    protocol="UDP",
                    source_ip="192.168.1.10",
                    seconds=index,
                )
            )

        # Three TCP SYN attempts from another source.
        for index in range(3):
            events.append(
                make_event(
                    event_id=f"tcp-{index}",
                    event_type="tcp_packet",
                    protocol="TCP",
                    source_ip="192.168.1.11",
                    seconds=index,
                    source_port=50000 + index,
                    destination_port=8080,
                    metadata={"tcp_flags": ["SYN"]},
                )
            )

        # Three HTTP requests from a third source.
        for index in range(3):
            events.append(
                make_event(
                    event_id=f"http-{index}",
                    event_type="http_request",
                    protocol="TCP",
                    source_ip="192.168.1.12",
                    seconds=index,
                    source_port=51000 + index,
                    destination_port=80,
                    metadata={
                        "http_method": "GET",
                        "http_path": "/api/users",
                    },
                )
            )

        findings = engine.analyze(make_context(events))

        assert len(findings) == 3

        findings_by_rule = {
            finding.rule_id: finding
            for finding in findings
        }

        assert findings_by_rule["DNS-001"].source_ip == "192.168.1.10"
        assert findings_by_rule["TCP-001"].source_ip == "192.168.1.11"
        assert findings_by_rule["HTTP-001"].source_ip == "192.168.1.12"

        assert findings_by_rule["DNS-001"].metadata["query_count"] == 3
        assert findings_by_rule["TCP-001"].metadata["attempt_count"] == 3
        assert findings_by_rule["HTTP-001"].metadata["request_count"] == 3

    def test_normal_traffic_produces_no_findings(self):
        engine = DetectionEngine(
            rules=[
                DNSBurstRule(threshold=3),
                TCPConnectionBurstRule(threshold=3),
                HTTPRequestBurstRule(threshold=3),
            ]
        )

        events = [
            make_event(
                event_id="dns-1",
                event_type="dns_query",
                protocol="UDP",
                source_ip="192.168.1.10",
            ),
            make_event(
                event_id="tcp-1",
                event_type="tcp_packet",
                protocol="TCP",
                source_ip="192.168.1.11",
                source_port=50000,
                destination_port=8080,
                metadata={"tcp_flags": ["SYN"]},
            ),
            make_event(
                event_id="http-1",
                event_type="http_request",
                protocol="TCP",
                source_ip="192.168.1.12",
                source_port=51000,
                destination_port=80,
                metadata={
                    "http_method": "GET",
                    "http_path": "/",
                },
            ),
        ]

        findings = engine.analyze(make_context(events))

        assert findings == []

    def test_tcp_syn_ack_does_not_trigger_connection_burst(self):
        engine = DetectionEngine(
            rules=[
                TCPConnectionBurstRule(threshold=1),
            ]
        )

        event = make_event(
            event_id="tcp-response",
            event_type="tcp_packet",
            protocol="TCP",
            source_ip="192.168.1.20",
            source_port=8080,
            destination_port=50000,
            metadata={"tcp_flags": ["SYN", "ACK"]},
        )

        findings = engine.analyze(make_context([event]))

        assert findings == []
