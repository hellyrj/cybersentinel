
"""Offline PCAP file reading for the Blue Team."""

from collections.abc import Iterator
from pathlib import Path

from scapy.error import Scapy_Exception
from scapy.packet import Packet
from scapy.utils import PcapReader as ScapyPcapReader


class PacketCaptureError(Exception):
    """Raised when a packet capture cannot be read."""


class OfflinePcapReader:
    """Reads packets sequentially from an offline PCAP file."""

    def __init__(self, file_path: str | Path) -> None:
        self.file_path = Path(file_path).expanduser()

    def iter_packets(self) -> Iterator[Packet]:
        """Yield packets from the PCAP file one at a time."""

        if not self.file_path.exists():
            raise PacketCaptureError(
                f"PCAP file does not exist: {self.file_path}"
            )

        if not self.file_path.is_file():
            raise PacketCaptureError(
                f"PCAP path is not a file: {self.file_path}"
            )

        if self.file_path.stat().st_size == 0:
            raise PacketCaptureError(
                f"PCAP file is empty: {self.file_path}"
            )

        try:
            with ScapyPcapReader(str(self.file_path)) as capture:
                for packet in capture:
                    yield packet

        except PacketCaptureError:
            raise

        except (Scapy_Exception, OSError, EOFError, ValueError) as exc:
            raise PacketCaptureError(
                f"Could not read PCAP file '{self.file_path}': {exc}"
            ) from exc
