
"""Tests for DNS burst detection."""

from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest

from cybersentinel.blue_team.detection.models import DetectionContext
from cybersentinel.blue_team.detection.rules.dns_burst import DNSBurstRule


BASE_TIME = datetime(2026, 12, 30, 10, 0, 0, tzinfo=timezone.utc)


def make_dns_event(
    *,
    source_ip="192.168.1.10",
    timestamp=None,
    event_id=None,
):
    timestamp = timestamp or BASE_TIME

    return {
        "event_id": event_id or str(uuid4()),
        "event_type": "dns_query",
        "application_protocol": "DNS",
        "transport_protocol": "UDP",
        "source": {"ip": source_ip, "port": 53000},
        "destination": {"ip": "8.8.8.8", "port": 53},
        "observed_at": (
            timestamp.isoformat().replace("+00:00", "Z")
        ),
        "protocol_metadata": {
            "dns_query_name": "example.com",
            "dns_query_type": "A",
        },
    }


def make_context(events):
    return DetectionContext(
        events=events,
        analyzed_at=BASE_TIME + timedelta(seconds=20),
    )


def test_detects_dns_burst_at_threshold():
    rule = DNSBurstRule(threshold=5, window_seconds=10)

    events = [
        make_dns_event(timestamp=BASE_TIME + timedelta(seconds=i))
        for i in range(5)
    ]

    findings = rule.detect(make_context(events))

    assert len(findings) == 1
    assert findings[0].rule_id == "DNS-001"
    assert findings[0].source_ip == "192.168.1.10"
    assert findings[0].metadata["query_count"] == 5
    assert len(findings[0].event_ids) == 5


def test_does_not_detect_below_threshold():
    rule = DNSBurstRule(threshold=5, window_seconds=10)

    events = [
        make_dns_event(timestamp=BASE_TIME + timedelta(seconds=i))
        for i in range(4)
    ]

    assert rule.detect(make_context(events)) == []


def test_does_not_detect_queries_outside_window():
    rule = DNSBurstRule(threshold=3, window_seconds=10)

    events = [
        make_dns_event(timestamp=BASE_TIME),
        make_dns_event(
            timestamp=BASE_TIME + timedelta(seconds=11)
        ),
        make_dns_event(
            timestamp=BASE_TIME + timedelta(seconds=22)
        ),
    ]

    assert rule.detect(make_context(events)) == []


def test_sliding_window_detects_burst_across_time_boundaries():
    rule = DNSBurstRule(threshold=3, window_seconds=10)

    events = [
        make_dns_event(timestamp=BASE_TIME),
        make_dns_event(
            timestamp=BASE_TIME + timedelta(seconds=9)
        ),
        make_dns_event(
            timestamp=BASE_TIME + timedelta(seconds=10)
        ),
    ]

    findings = rule.detect(make_context(events))

    assert len(findings) == 1
    assert findings[0].metadata["query_count"] == 3


def test_groups_queries_by_source_ip():
    rule = DNSBurstRule(threshold=3, window_seconds=10)

    events = []

    for source_ip in ("192.168.1.10", "192.168.1.20"):
        for i in range(3):
            events.append(
                make_dns_event(
                    source_ip=source_ip,
                    timestamp=BASE_TIME + timedelta(seconds=i),
                )
            )

    findings = rule.detect(make_context(events))

    assert len(findings) == 2
    assert {finding.source_ip for finding in findings} == {
        "192.168.1.10",
        "192.168.1.20",
    }


def test_ignores_non_dns_events():
    rule = DNSBurstRule(threshold=1)

    event = make_dns_event()
    event["event_type"] = "tcp_packet"

    assert rule.detect(make_context([event])) == []


def test_ignores_duplicate_event_ids():
    rule = DNSBurstRule(threshold=2)

    event_id = str(uuid4())

    events = [
        make_dns_event(event_id=event_id),
        make_dns_event(event_id=event_id),
    ]

    assert rule.detect(make_context(events)) == []


@pytest.mark.parametrize(
    "threshold",
    [0, -1, True, 1.5, "5"],
)
def test_rejects_invalid_threshold(threshold):
    with pytest.raises(ValueError):
        DNSBurstRule(threshold=threshold)


@pytest.mark.parametrize(
    "window_seconds",
    [0, -1, True, 1.5, "10"],
)
def test_rejects_invalid_window(window_seconds):
    with pytest.raises(ValueError):
        DNSBurstRule(window_seconds=window_seconds)


def test_rejects_invalid_source_ip():
    rule = DNSBurstRule(threshold=1)

    event = make_dns_event()
    event["source"]["ip"] = "not-an-ip"

    with pytest.raises(ValueError, match="invalid source IP"):
        rule.detect(make_context([event]))


def test_rejects_timestamp_without_timezone():
    rule = DNSBurstRule(threshold=1)

    event = make_dns_event()
    event["observed_at"] = "2026-12-30T10:00:00"

    with pytest.raises(ValueError, match="timezone"):
        rule.detect(make_context([event]))


def test_rejects_invalid_timestamp():
    rule = DNSBurstRule(threshold=1)

    event = make_dns_event()
    event["observed_at"] = "not-a-timestamp"

    with pytest.raises(ValueError, match="Invalid event timestamp"):
        rule.detect(make_context([event]))


def test_rejects_dns_event_without_event_id():
    rule = DNSBurstRule(threshold=1)

    event = make_dns_event()
    del event["event_id"]

    with pytest.raises(ValueError, match="event_id"):
        rule.detect(make_context([event]))


def test_finding_contains_analysis_timestamp():
    rule = DNSBurstRule(threshold=1)

    findings = rule.detect(
        make_context([make_dns_event()])
    )

    assert findings[0].detected_at == (
        BASE_TIME + timedelta(seconds=20)
    ).isoformat().replace("+00:00", "Z")
