"""Integration tests for the complete Blue Team pipeline."""

from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest

from cybersentinel.blue_team.alerting.alert_manager import AlertManager
from cybersentinel.blue_team.alerting.alert_store import SQLiteAlertStore
from cybersentinel.blue_team.blue_team_pipeline import BlueTeamPipeline
from cybersentinel.blue_team.detection.engine import DetectionEngine
from cybersentinel.blue_team.detection.rules import (
    DNSBurstRule,
    HTTPRequestBurstRule,
    TCPConnectionBurstRule,
)
from cybersentinel.blue_team.event_store import SQLiteEventStore
from cybersentinel.blue_team.network_event_pipeline import (
    NetworkEventPipeline,
    NetworkEventPipelineResult,
)


BASE_TIME = datetime(2026, 12, 31, 8, 0, 0, tzinfo=timezone.utc)


class StubNetworkEventPipeline(NetworkEventPipeline):
    """Return controlled events without requiring a real PCAP."""

    def __init__(self, events):
        super().__init__()
        self.events = tuple(events)
        self.calls = []

    def process_pcap(self, file_path, capture_session_id):
        self.calls.append((file_path, capture_session_id))

        # Return events belonging to the requested capture session.
        session_events = tuple(
            {
                **event,
                "capture_session_id": capture_session_id,
            }
            for event in self.events
        )

        return NetworkEventPipelineResult(
            events=session_events,
            packets_processed=len(session_events),
            packets_with_errors=0,
        )


def make_dns_event(source_ip="192.168.1.10", seconds=0):
    """Build a schema-valid DNS query event."""

    timestamp = BASE_TIME + timedelta(seconds=seconds)

    return {
        "schema_version": "1.0",
        "event_id": str(uuid4()),
        "capture_session_id": str(uuid4()),
        "observed_at": timestamp.isoformat().replace("+00:00", "Z"),
        "source": {"ip": source_ip, "port": 53000 + seconds},
        "destination": {"ip": "192.168.1.1", "port": 53},
        "transport_protocol": "UDP",
        "event_type": "dns_query",
        "application_protocol": "DNS",
        "protocol_metadata": {
            "dns_query_name": f"example-{seconds}.com",
            "dns_query_type": "A",
        },
    }

def make_tcp_event(
    source_ip="192.168.1.11",
    seconds=0,
    destination_port=8080,
):
    """Build a schema-valid TCP SYN event."""

    timestamp = BASE_TIME + timedelta(seconds=seconds)

    return {
        "schema_version": "1.0",
        "event_id": str(uuid4()),
        "capture_session_id": str(uuid4()),
        "observed_at": timestamp.isoformat().replace("+00:00", "Z"),
        "source": {"ip": source_ip, "port": 40000 + seconds},
        "destination": {
            "ip": "192.168.1.20",
            "port": destination_port,
        },
        "transport_protocol": "TCP",
        "event_type": "tcp_packet",
        "application_protocol": None,
        "protocol_metadata": {
            "tcp_flags": ["SYN"],
        },
    }


def make_http_event(source_ip="192.168.1.12", seconds=0):
    """Build a schema-valid HTTP request event."""

    timestamp = BASE_TIME + timedelta(seconds=seconds)

    return {
        "schema_version": "1.0",
        "event_id": str(uuid4()),
        "capture_session_id": str(uuid4()),
        "observed_at": timestamp.isoformat().replace("+00:00", "Z"),
        "source": {"ip": source_ip, "port": 45000 + seconds},
        "destination": {"ip": "192.168.1.30", "port": 8080},
        "transport_protocol": "TCP",
        "event_type": "http_request",
        "application_protocol": "HTTP",
        "protocol_metadata": {
            "http_method": "GET",
            "http_path": "/api/users",
        },
    }


@pytest.fixture
def pipeline_dependencies(tmp_path):
    """Create real stores and detection components."""

    event_store = SQLiteEventStore(tmp_path / "events.db")
    alert_store = SQLiteAlertStore(tmp_path / "alerts.db")

    yield event_store, alert_store

    event_store.close()
    alert_store.close()


def make_pipeline(events, event_store, alert_store, threshold=3):
    """Construct a pipeline using real detection and storage components."""

    network_pipeline = StubNetworkEventPipeline(events)

    pipeline = BlueTeamPipeline(
        network_pipeline=network_pipeline,
        event_store=event_store,
        detection_engine=DetectionEngine(
            rules=[
                DNSBurstRule(threshold=threshold, window_seconds=10),
                HTTPRequestBurstRule(threshold=threshold, window_seconds=10),
                TCPConnectionBurstRule(threshold=threshold, window_seconds=10),
            ]
        ),
        alert_manager=AlertManager(),
        alert_store=alert_store,
    )

    return pipeline, network_pipeline


class TestBlueTeamPipeline:
    def test_processes_events_detects_burst_and_stores_alert(
        self,
        pipeline_dependencies,
    ):
        event_store, alert_store = pipeline_dependencies

        events = [
            make_dns_event(seconds=index)
            for index in range(3)
        ]

        pipeline, network_pipeline = make_pipeline(
            events,
            event_store,
            alert_store,
        )

        session_id = str(uuid4())

        result = pipeline.process_pcap(
            "sample.pcap",
            session_id,
        )

        assert network_pipeline.calls == [("sample.pcap", session_id)]
        assert result.network_result.packets_processed == 3
        assert result.network_result.packets_with_errors == 0
        assert result.network_result.events_created == 3

        assert result.events_stored == 3
        assert result.events_analyzed == 3
        assert result.findings_created == 1
        assert result.alerts_created == 1

        alert = result.alerts_stored[0]

        assert alert["rule_id"] == "DNS-001"
        assert alert["severity"] == "medium"
        assert len(alert["event_ids"]) == 3

        stored_alert = alert_store.get_alert(alert["alert_id"])

        assert stored_alert is not None
        assert stored_alert["alert"] == alert
        assert stored_alert["status"] == "new"

    def test_normal_traffic_creates_no_alerts(
        self,
        pipeline_dependencies,
    ):
        event_store, alert_store = pipeline_dependencies

        events = [
            make_dns_event(seconds=0),
            make_dns_event(seconds=1),
        ]

        pipeline, _ = make_pipeline(
            events,
            event_store,
            alert_store,
            threshold=3,
        )

        result = pipeline.process_pcap(
            "normal.pcap",
            str(uuid4()),
        )

        assert result.events_stored == 2
        assert result.events_analyzed == 2
        assert result.findings_created == 0
        assert result.alerts_created == 0
        assert alert_store.count_alerts() == 0

    def test_empty_capture_produces_empty_result(
        self,
        pipeline_dependencies,
    ):
        event_store, alert_store = pipeline_dependencies

        pipeline, _ = make_pipeline(
            [],
            event_store,
            alert_store,
        )

        result = pipeline.process_pcap(
            "empty.pcap",
            str(uuid4()),
        )

        assert result.network_result.packets_processed == 0
        assert result.events_stored == 0
        assert result.events_analyzed == 0
        assert result.findings == ()
        assert result.alerts_stored == ()

    def test_rerunning_same_session_does_not_duplicate_events_or_alerts(
        self,
        pipeline_dependencies,
    ):
        event_store, alert_store = pipeline_dependencies

        events = [
            make_dns_event(seconds=index)
            for index in range(3)
        ]

        pipeline, _ = make_pipeline(
            events,
            event_store,
            alert_store,
        )

        session_id = str(uuid4())

        first_result = pipeline.process_pcap(
            "burst.pcap",
            session_id,
        )

        second_result = pipeline.process_pcap(
            "burst.pcap",
            session_id,
        )

        assert first_result.events_stored == 3
        assert second_result.events_stored == 0

        assert second_result.events_analyzed == 3
        assert second_result.findings_created == 1

        # AlertManager suppresses the identical finding in this process.
        assert first_result.alerts_created == 1
        assert second_result.alerts_created == 0
        assert alert_store.count_alerts() == 1

    def test_events_from_other_sessions_are_not_analyzed(
        self,
        pipeline_dependencies,
    ):
        event_store, alert_store = pipeline_dependencies

        # Prepopulate a different session with enough events to trigger.
        other_session = str(uuid4())

        other_events = [
            {
                **make_dns_event(seconds=index),
                "capture_session_id": other_session,
            }
            for index in range(3)
        ]

        assert event_store.store_events(other_events) == 3

        pipeline, _ = make_pipeline(
            [],
            event_store,
            alert_store,
        )

        current_session = str(uuid4())

        result = pipeline.process_pcap(
            "empty-current-session.pcap",
            current_session,
        )

        assert result.events_analyzed == 0
        assert result.findings_created == 0
        assert result.alerts_created == 0

    
    def test_duplicate_alert_is_suppressed_after_database_restart(
        self,
        tmp_path,
    ):
        """Persistent deduplication survives an application restart."""

        event_store = SQLiteEventStore(tmp_path / "events.db")
        alert_store = SQLiteAlertStore(tmp_path / "alerts.db")

        try:
            events = [
                make_dns_event(seconds=index)
                for index in range(3)
            ]

            session_id = str(uuid4())

            # First application run.
            first_pipeline, _ = make_pipeline(
                events,
                event_store,
                alert_store,
            )

            first_result = first_pipeline.process_pcap(
                "burst.pcap",
                session_id,
            )

            assert first_result.findings_created == 1
            assert first_result.alerts_created == 1
            assert alert_store.count_alerts() == 1

            # Simulate application shutdown.
            alert_store.close()

            # Simulate application restart.
            alert_store = SQLiteAlertStore(
                tmp_path / "alerts.db"
            )

            # A new pipeline gets a fresh AlertManager.
            second_pipeline, _ = make_pipeline(
                events,
                event_store,
                alert_store,
            )

            second_result = second_pipeline.process_pcap(
                "burst.pcap",
                session_id,
            )

            # Detection runs again, but SQLite rejects the duplicate.
            assert second_result.findings_created == 1
            assert second_result.alerts_created == 0
            assert alert_store.count_alerts() == 1

        finally:
            event_store.close()
            alert_store.close()


    def test_rejects_invalid_dependencies(self, pipeline_dependencies):
        event_store, alert_store = pipeline_dependencies

        with pytest.raises(TypeError, match="network_pipeline"):
            BlueTeamPipeline(
                network_pipeline=object(),
                event_store=event_store,
                detection_engine=DetectionEngine([]),
                alert_manager=AlertManager(),
                alert_store=alert_store,
            )
    def test_detects_dns_tcp_and_http_brusts_and_stores(
            self,
            pipeline_dependencies,
    ):
        event_store, alert_store = pipeline_dependencies

        events = []

        #three dns queries from one source
        events.extend(
            make_dns_event(
                source_ip="192.168.1.10",
                seconds=index,
            )
            for index in range(3)
        )

        #three tcp syn attempts from another source 

        events.extend(
            make_tcp_event(
                source_ip="192.168.1.11",
                seconds=index,
                destination_port=8080 + index,
            )
            for index in range(3)
        )

         # Three HTTP requests from a third source.
        events.extend(
            make_http_event(
                source_ip="192.168.1.12",
                seconds=index,
            )
           for index in range(3)
        )

        pipeline, _ = make_pipeline(
            events,
            event_store,
            alert_store,
            threshold=3,
        )

        result = pipeline.process_pcap(
            "mixed-traffic.pcap",
             str(uuid4()),
        )

        assert result.events_stored == 9
        assert result.events_analyzed == 9

        assert result.findings_created == 3
        assert result.alerts_created == 3

        findings_by_rule = {
            finding.rule_id: finding
            for finding in result.findings
        }

        assert set(findings_by_rule) == {
             "DNS-001",
            "TCP-001",
            "HTTP-001",
        }

        assert findings_by_rule["DNS-001"].source_ip == "192.168.1.10"
        assert findings_by_rule["TCP-001"].source_ip == "192.168.1.11"
        assert findings_by_rule["HTTP-001"].source_ip == "192.168.1.12"

        assert findings_by_rule["DNS-001"].metadata["query_count"] == 3
        assert findings_by_rule["TCP-001"].metadata["attempt_count"] == 3
        assert findings_by_rule["HTTP-001"].metadata["request_count"] == 3

        assert alert_store.count_alerts() == 3

        stored_rule_ids = {
            alert_store.get_alert(alert["alert_id"])["alert"]["rule_id"]
            for alert in result.alerts_stored
     }

        assert stored_rule_ids == {
            "DNS-001",
            "TCP-001",
           "HTTP-001",
        }

