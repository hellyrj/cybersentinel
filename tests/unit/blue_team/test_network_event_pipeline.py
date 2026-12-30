
from types import SimpleNamespace
from uuid import uuid4

import pytest
from scapy.all import Ether, IP, TCP, wrpcap

from cybersentinel.blue_team.network_event_pipeline import (
    NetworkEventPipeline,
    NetworkEventPipelineResult,
)


class FakeReader:
    def __init__(self, packets):
        self.packets = packets

    def iter_packets(self):
        yield from self.packets


class FakeProcessor:
    def __init__(self, results):
        self.results = iter(results)
        self.calls = 0

    def process(self, packet):
        self.calls += 1
        return next(self.results)


class FakeBuilder:
    def __init__(self):
        self.calls = []

    def build(self, result, capture_session_id):
        self.calls.append((result, capture_session_id))
        return [{"event_id": str(uuid4())}]


def make_result(errors=()):
    return SimpleNamespace(errors=errors)


def test_processes_every_packet():
    packets = [object(), object(), object()]

    processor = FakeProcessor([
        make_result(),
        make_result(),
        make_result(),
    ])
    builder = FakeBuilder()

    pipeline = NetworkEventPipeline(
        reader=FakeReader(packets),
        processor=processor,
        builder=builder,
    )

    session_id = str(uuid4())
    result = pipeline.process_pcap("unused.pcap", session_id)

    assert processor.calls == 3
    assert len(builder.calls) == 3
    assert result.packets_processed == 3
    assert result.packets_with_errors == 0
    assert result.events_created == 3

    assert all(
        call_session_id == session_id
        for _, call_session_id in builder.calls
    )


def test_counts_packets_with_processing_errors():
    packets = [object(), object(), object()]

    processor = FakeProcessor([
        make_result(),
        make_result(errors=("DNS parsing failed",)),
        make_result(errors=("HTTP parsing failed",)),
    ])

    pipeline = NetworkEventPipeline(
        reader=FakeReader(packets),
        processor=processor,
        builder=FakeBuilder(),
    )

    result = pipeline.process_pcap(
        "unused.pcap",
        str(uuid4()),
    )

    assert result.packets_processed == 3
    assert result.packets_with_errors == 2


def test_returns_no_events_for_empty_capture():
    pipeline = NetworkEventPipeline(
        reader=FakeReader([]),
        processor=FakeProcessor([]),
        builder=FakeBuilder(),
    )

    result = pipeline.process_pcap(
        "unused.pcap",
        str(uuid4()),
    )

    assert result.events == ()
    assert result.packets_processed == 0
    assert result.packets_with_errors == 0
    assert result.events_created == 0


def test_processes_real_pcap_file(tmp_path):
    pcap_path = tmp_path / "sample.pcap"

    packet = (
        Ether()
        / IP(src="192.168.1.10", dst="192.168.1.20")
        / TCP(sport=45000, dport=8080, flags="S", seq=100)
    )

    wrpcap(str(pcap_path), [packet])

    pipeline = NetworkEventPipeline()
    session_id = str(uuid4())

    result = pipeline.process_pcap(
        str(pcap_path),
        session_id,
    )

    assert result.packets_processed == 1
    assert result.packets_with_errors == 0
    assert result.events_created >= 1

    event = result.events[0]

    assert event["capture_session_id"] == session_id
    assert event["transport_protocol"] == "TCP"
    assert event["event_type"] == "tcp_packet"


def test_pipeline_result_counts_events():
    result = NetworkEventPipelineResult(
        events=(
            {"event_id": "one"},
            {"event_id": "two"},
        ),
        packets_processed=2,
        packets_with_errors=0,
    )

    assert result.events_created == 2
