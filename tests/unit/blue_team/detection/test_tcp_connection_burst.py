
"""Tests for the TCP SYN connection burst detection rule."""

from datetime import datetime, timedelta, timezone

import pytest

from cybersentinel.blue_team.detection.models import DetectionContext
from cybersentinel.blue_team.detection.rules.tcp_connection_burst import (
    TCPConnectionBurstRule,
)


BASE_TIME = datetime(2026, 12, 30, 10, 0, 0, tzinfo=timezone.utc)


def make_event(
    event_id="event-1",
    seconds=0,
    source_ip="192.168.1.10",
    source_port=50000,
    destination_ip="192.168.1.20",
    destination_port=8080,
    flags=None,
    event_type="tcp_packet",
    protocol="TCP",
):
    """Create a normalized TCP network event for testing."""

    timestamp = BASE_TIME + timedelta(seconds=seconds)

    return {
        "schema_version": "1.0",
        "event_id": event_id,
        "capture_session_id": "test-session",
        "observed_at": timestamp.isoformat().replace("+00:00", "Z"),
        "source": {
            "ip": source_ip,
            "port": source_port,
        },
        "destination": {
            "ip": destination_ip,
            "port": destination_port,
        },
        "transport_protocol": protocol,
        "event_type": event_type,
        "protocol_metadata": {
            "tcp_flags": flags if flags is not None else ["SYN"],
        },
    }


def make_context(events):
    return DetectionContext(
        events=events,
        analyzed_at=BASE_TIME + timedelta(seconds=20),
    )


class TestTCPConnectionBurstRule:
    def test_default_configuration(self):
        rule = TCPConnectionBurstRule()

        assert rule.rule_id == "TCP-001"
        assert rule.rule_name == "TCP SYN Connection Burst"
        assert rule.severity == "medium"
        assert rule.threshold == 20
        assert rule.window == timedelta(seconds=10)
        assert rule.retransmission_suppression == timedelta(seconds=5)

    @pytest.mark.parametrize("threshold", [0, -1, True, 1.5, "10"])
    def test_rejects_invalid_threshold(self, threshold):
        with pytest.raises(ValueError):
            TCPConnectionBurstRule(threshold=threshold)

    @pytest.mark.parametrize("window", [0, -1, True, 1.5, "10"])
    def test_rejects_invalid_window(self, window):
        with pytest.raises(ValueError):
            TCPConnectionBurstRule(window_seconds=window)

    @pytest.mark.parametrize("interval", [0, -1, True, 1.5, "5"])
    def test_rejects_invalid_retransmission_interval(self, interval):
        with pytest.raises(ValueError):
            TCPConnectionBurstRule(
                retransmission_suppression_seconds=interval
            )

    def test_detects_connection_burst(self):
        rule = TCPConnectionBurstRule(
            threshold=3,
            window_seconds=10,
        )

        events = [
            make_event("event-1", source_port=50001),
            make_event("event-2", source_port=50002),
            make_event("event-3", source_port=50003),
        ]

        findings = rule.detect(make_context(events))

        assert len(findings) == 1
        assert findings[0].rule_id == "TCP-001"
        assert findings[0].source_ip == "192.168.1.10"
        assert findings[0].metadata["attempt_count"] == 3

    def test_does_not_detect_below_threshold(self):
        rule = TCPConnectionBurstRule(threshold=3)

        events = [
            make_event("event-1", source_port=50001),
            make_event("event-2", source_port=50002),
        ]

        findings = rule.detect(make_context(events))

        assert findings == []

    def test_ignores_syn_ack_packets(self):
        rule = TCPConnectionBurstRule(threshold=1)

        event = make_event(
            flags=["SYN", "ACK"],
        )

        assert rule.detect(make_context([event])) == []

    def test_ignores_ack_only_packets(self):
        rule = TCPConnectionBurstRule(threshold=1)

        event = make_event(flags=["ACK"])

        assert rule.detect(make_context([event])) == []

    def test_ignores_non_tcp_events(self):
        rule = TCPConnectionBurstRule(threshold=1)

        event = make_event(
            event_type="udp_packet",
            protocol="UDP",
        )

        assert rule.detect(make_context([event])) == []

    def test_suppresses_retransmitted_syn_packets(self):
        rule = TCPConnectionBurstRule(
            threshold=2,
            retransmission_suppression_seconds=5,
        )

        events = [
            make_event("event-1", seconds=0, source_port=50001),
            make_event("event-2", seconds=2, source_port=50001),
            make_event("event-3", seconds=3, source_port=50002),
        ]

        findings = rule.detect(make_context(events))

        assert len(findings) == 1
        assert findings[0].event_ids == ("event-1", "event-3")
        assert findings[0].metadata["attempt_count"] == 2

    def test_counts_same_tuple_after_suppression_interval(self):
        rule = TCPConnectionBurstRule(
            threshold=2,
            retransmission_suppression_seconds=5,
        )

        events = [
            make_event("event-1", seconds=0, source_port=50001),
            make_event("event-2", seconds=5, source_port=50001),
        ]

        findings = rule.detect(make_context(events))

        assert len(findings) == 1
        assert findings[0].metadata["attempt_count"] == 2

    def test_analyzes_different_source_ips_independently(self):
        rule = TCPConnectionBurstRule(threshold=2)

        events = [
            make_event(
                "event-1",
                source_ip="192.168.1.10",
                source_port=50001,
            ),
            make_event(
                "event-2",
                source_ip="192.168.1.10",
                source_port=50002,
            ),
            make_event(
                "event-3",
                source_ip="192.168.1.11",
                source_port=50003,
            ),
        ]

        findings = rule.detect(make_context(events))

        assert len(findings) == 1
        assert findings[0].source_ip == "192.168.1.10"

    def test_uses_sliding_time_window(self):
        rule = TCPConnectionBurstRule(
            threshold=3,
            window_seconds=10,
        )

        events = [
            make_event("event-1", seconds=0, source_port=50001),
            make_event("event-2", seconds=5, source_port=50002),
            make_event("event-3", seconds=10, source_port=50003),
        ]

        findings = rule.detect(make_context(events))

        assert len(findings) == 1
        assert findings[0].metadata["attempt_count"] == 3

    def test_does_not_detect_attempts_outside_window(self):
        rule = TCPConnectionBurstRule(
            threshold=3,
            window_seconds=10,
        )

        events = [
            make_event("event-1", seconds=0, source_port=50001),
            make_event("event-2", seconds=5, source_port=50002),
            make_event("event-3", seconds=10.1, source_port=50003),
        ]

        findings = rule.detect(make_context(events))

        assert findings == []

    def test_ignores_duplicate_event_ids(self):
        rule = TCPConnectionBurstRule(threshold=2)

        first = make_event("duplicate-id", source_port=50001)
        duplicate = make_event(
            "duplicate-id",
            seconds=1,
            source_port=50002,
        )

        findings = rule.detect(make_context([first, duplicate]))

        assert findings == []

    def test_rejects_invalid_source_ip(self):
        rule = TCPConnectionBurstRule(threshold=1)

        event = make_event(source_ip="not-an-ip")

        with pytest.raises(ValueError, match="invalid IP"):
            rule.detect(make_context([event]))

    def test_rejects_invalid_destination_ip(self):
        rule = TCPConnectionBurstRule(threshold=1)

        event = make_event(destination_ip="not-an-ip")

        with pytest.raises(ValueError, match="invalid IP"):
            rule.detect(make_context([event]))

    @pytest.mark.parametrize("port", [0, 65536, True, "8080", None])
    def test_rejects_invalid_source_port(self, port):
        rule = TCPConnectionBurstRule(threshold=1)

        event = make_event(source_port=port)

        with pytest.raises(ValueError, match="valid port"):
            rule.detect(make_context([event]))

    @pytest.mark.parametrize("port", [0, 65536, True, "8080", None])
    def test_rejects_invalid_destination_port(self, port):
        rule = TCPConnectionBurstRule(threshold=1)

        event = make_event(destination_port=port)

        with pytest.raises(ValueError, match="valid port"):
            rule.detect(make_context([event]))

    def test_rejects_invalid_timestamp(self):
        rule = TCPConnectionBurstRule(threshold=1)

        event = make_event()
        event["observed_at"] = "not-a-timestamp"

        with pytest.raises(ValueError, match="Invalid event timestamp"):
            rule.detect(make_context([event]))

    def test_rejects_timezone_naive_timestamp(self):
        rule = TCPConnectionBurstRule(threshold=1)

        event = make_event()
        event["observed_at"] = "2026-12-30T10:00:00"

        with pytest.raises(ValueError, match="timezone"):
            rule.detect(make_context([event]))

    def test_rejects_timezone_naive_analysis_time(self):
        rule = TCPConnectionBurstRule(threshold=1)

        context = DetectionContext(
            events=[],
            analyzed_at=datetime(2026, 12, 30, 10, 0, 0),
        )

        with pytest.raises(ValueError, match="timezone-aware"):
            rule.detect(context)

    def test_rejects_invalid_context(self):
        rule = TCPConnectionBurstRule()

        with pytest.raises(TypeError):
            rule.detect([])

    def test_finding_contains_correct_evidence_and_metadata(self):
        rule = TCPConnectionBurstRule(
            threshold=2,
            window_seconds=10,
        )

        events = [
            make_event("event-1", source_port=50001),
            make_event("event-2", source_port=50002),
        ]

        findings = rule.detect(make_context(events))

        finding = findings[0]

        assert finding.rule_id == "TCP-001"
        assert finding.rule_name == "TCP SYN Connection Burst"
        assert finding.severity == "medium"
        assert finding.source_ip == "192.168.1.10"
        assert finding.event_ids == ("event-1", "event-2")
        assert finding.detected_at == "2026-12-30T10:00:20Z"
        assert finding.metadata == {
            "attempt_count": 2,
            "threshold": 2,
            "window_seconds": 10.0,
            "retransmission_suppression_seconds": 5.0,
        }
