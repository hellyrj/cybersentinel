
"""Tests for HTTP request burst detection."""

from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest

from cybersentinel.blue_team.detection.models import DetectionContext
from cybersentinel.blue_team.detection.rules.http_request_burst import (
    HTTPRequestBurstRule,
)


BASE_TIME = datetime(2026, 12, 31, 10, 0, 0, tzinfo=timezone.utc)


def make_http_event(
    *,
    source_ip="192.168.1.10",
    timestamp=None,
    event_id=None,
    method="GET",
    event_type="http_request",
    application_protocol="HTTP",
):
    timestamp = timestamp or BASE_TIME

    return {
        "event_id": event_id or str(uuid4()),
        "event_type": event_type,
        "application_protocol": application_protocol,
        "transport_protocol": "TCP",
        "source": {"ip": source_ip, "port": 51000},
        "destination": {"ip": "192.168.1.1", "port": 80},
        "observed_at": timestamp.isoformat().replace("+00:00", "Z"),
        "protocol_metadata": {
            "http_method": method,
            "http_path": "/api/users",
        },
    }


def make_context(events):
    return DetectionContext(
        events=events,
        analyzed_at=BASE_TIME + timedelta(seconds=20),
    )


def test_detects_http_request_burst_at_threshold():
    rule = HTTPRequestBurstRule(threshold=5, window_seconds=10)

    events = [
        make_http_event(timestamp=BASE_TIME + timedelta(seconds=i))
        for i in range(5)
    ]

    findings = rule.detect(make_context(events))

    assert len(findings) == 1
    assert findings[0].rule_id == "HTTP-001"
    assert findings[0].rule_name == "HTTP Request Burst"
    assert findings[0].severity == "medium"
    assert findings[0].source_ip == "192.168.1.10"
    assert findings[0].metadata["request_count"] == 5
    assert findings[0].metadata["threshold"] == 5
    assert len(findings[0].event_ids) == 5


def test_does_not_detect_below_threshold():
    rule = HTTPRequestBurstRule(threshold=5)

    events = [
        make_http_event(timestamp=BASE_TIME + timedelta(seconds=i))
        for i in range(4)
    ]

    assert rule.detect(make_context(events)) == []


def test_does_not_detect_requests_outside_window():
    rule = HTTPRequestBurstRule(threshold=3, window_seconds=10)

    events = [
        make_http_event(timestamp=BASE_TIME),
        make_http_event(
            timestamp=BASE_TIME + timedelta(seconds=11)
        ),
        make_http_event(
            timestamp=BASE_TIME + timedelta(seconds=22)
        ),
    ]

    assert rule.detect(make_context(events)) == []


def test_sliding_window_detects_burst_across_time_boundaries():
    rule = HTTPRequestBurstRule(threshold=3, window_seconds=10)

    events = [
        make_http_event(timestamp=BASE_TIME),
        make_http_event(
            timestamp=BASE_TIME + timedelta(seconds=9)
        ),
        make_http_event(
            timestamp=BASE_TIME + timedelta(seconds=10)
        ),
    ]

    findings = rule.detect(make_context(events))

    assert len(findings) == 1
    assert findings[0].metadata["request_count"] == 3


def test_groups_requests_by_source_ip():
    rule = HTTPRequestBurstRule(threshold=3)

    events = []

    for source_ip in ("192.168.1.10", "192.168.1.20"):
        for i in range(3):
            events.append(
                make_http_event(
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


@pytest.mark.parametrize(
    "method",
    ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"],
)
def test_counts_different_http_methods(method):
    rule = HTTPRequestBurstRule(threshold=1)

    findings = rule.detect(
        make_context([make_http_event(method=method)])
    )

    assert len(findings) == 1
    assert findings[0].metadata["request_count"] == 1


def test_ignores_non_http_events():
    rule = HTTPRequestBurstRule(threshold=1)

    event = make_http_event()
    event["event_type"] = "tcp_packet"

    assert rule.detect(make_context([event])) == []


def test_ignores_events_without_http_application_protocol():
    rule = HTTPRequestBurstRule(threshold=1)

    event = make_http_event()
    event["application_protocol"] = None

    assert rule.detect(make_context([event])) == []


def test_ignores_http_response_events():
    rule = HTTPRequestBurstRule(threshold=1)

    event = make_http_event()
    event["event_type"] = "tcp_packet"
    event["protocol_metadata"] = {
        "http_status_code": 200,
    }

    assert rule.detect(make_context([event])) == []


def test_ignores_duplicate_event_ids():
    rule = HTTPRequestBurstRule(threshold=2)

    event_id = str(uuid4())

    events = [
        make_http_event(event_id=event_id),
        make_http_event(event_id=event_id),
    ]

    assert rule.detect(make_context(events)) == []


@pytest.mark.parametrize(
    "threshold",
    [0, -1, True, 1.5, "5"],
)
def test_rejects_invalid_threshold(threshold):
    with pytest.raises(ValueError):
        HTTPRequestBurstRule(threshold=threshold)


@pytest.mark.parametrize(
    "window_seconds",
    [0, -1, True, 1.5, "10"],
)
def test_rejects_invalid_window(window_seconds):
    with pytest.raises(ValueError):
        HTTPRequestBurstRule(window_seconds=window_seconds)


def test_rejects_invalid_source_ip():
    rule = HTTPRequestBurstRule(threshold=1)

    event = make_http_event()
    event["source"]["ip"] = "not-an-ip"

    with pytest.raises(ValueError, match="invalid source IP"):
        rule.detect(make_context([event]))


def test_rejects_timestamp_without_timezone():
    rule = HTTPRequestBurstRule(threshold=1)

    event = make_http_event()
    event["observed_at"] = "2026-12-31T10:00:00"

    with pytest.raises(ValueError, match="timezone"):
        rule.detect(make_context([event]))


def test_rejects_invalid_timestamp():
    rule = HTTPRequestBurstRule(threshold=1)

    event = make_http_event()
    event["observed_at"] = "not-a-timestamp"

    with pytest.raises(ValueError, match="Invalid event timestamp"):
        rule.detect(make_context([event]))


def test_rejects_http_request_without_event_id():
    rule = HTTPRequestBurstRule(threshold=1)

    event = make_http_event()
    del event["event_id"]

    with pytest.raises(ValueError, match="event_id"):
        rule.detect(make_context([event]))


def test_rejects_http_request_without_source():
    rule = HTTPRequestBurstRule(threshold=1)

    event = make_http_event()
    del event["source"]

    with pytest.raises(ValueError, match="source"):
        rule.detect(make_context([event]))


def test_rejects_http_request_without_valid_method():
    rule = HTTPRequestBurstRule(threshold=1)

    event = make_http_event()
    del event["protocol_metadata"]["http_method"]

    with pytest.raises(ValueError, match="HTTP method"):
        rule.detect(make_context([event]))


def test_rejects_naive_analysis_timestamp():
    rule = HTTPRequestBurstRule(threshold=1)

    context = DetectionContext(
        events=[make_http_event()],
        analyzed_at=datetime(2026, 12, 31, 10, 0, 20),
    )

    with pytest.raises(ValueError, match="timezone-aware"):
        rule.detect(context)


def test_finding_contains_analysis_timestamp():
    rule = HTTPRequestBurstRule(threshold=1)

    findings = rule.detect(
        make_context([make_http_event()])
    )

    expected = (
        BASE_TIME + timedelta(seconds=20)
    ).isoformat().replace("+00:00", "Z")

    assert findings[0].detected_at == expected
