
"""End-to-end offline network event processing pipeline."""

from dataclasses import dataclass

from cybersentinel.blue_team.network_event_builder import (
    NetworkEventBuilder,
)
from cybersentinel.blue_team.packet_capture import OfflinePcapReader
from cybersentinel.blue_team.packet_processor import PacketProcessor


@dataclass(frozen=True, slots=True)
class NetworkEventPipelineResult:
    """Summary of one PCAP processing run."""

    events: tuple[dict, ...]
    packets_processed: int
    packets_with_errors: int

    @property
    def events_created(self) -> int:
        """Return the number of generated network events."""
        return len(self.events)


class NetworkEventPipeline:
    """Read PCAP packets and convert them into validated events."""

    def __init__(
        self,
        reader: OfflinePcapReader | None = None,
        processor: PacketProcessor | None = None,
        builder: NetworkEventBuilder | None = None,
    ) -> None:
        self.reader = reader
        self.processor = processor or PacketProcessor()
        self.builder = builder or NetworkEventBuilder()

    def process_pcap(
        self,
        file_path: str,
        capture_session_id: str,
    ) -> NetworkEventPipelineResult:
        """Process a PCAP file and return its network events."""

        reader = self.reader or OfflinePcapReader(file_path)

        events = []
        packets_processed = 0
        packets_with_errors = 0

        for packet in reader.iter_packets():
            packets_processed += 1

            result = self.processor.process(packet)

            if result.errors:
                packets_with_errors += 1

            packet_events = self.builder.build(
                result=result,
                capture_session_id=capture_session_id,
            )

            events.extend(packet_events)

        return NetworkEventPipelineResult(
            events=tuple(events),
            packets_processed=packets_processed,
            packets_with_errors=packets_with_errors,
        )
