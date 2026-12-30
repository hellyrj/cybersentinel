
"""Tests for the offline PCAP reader."""

import pytest

from scapy.all import Ether, IP, TCP, wrpcap

from cybersentinel.blue_team.packet_capture import (
    OfflinePcapReader,
    PacketCaptureError,
)


def test_reads_packets_from_pcap(tmp_path):
    """The reader should return packets from a valid PCAP."""

    pcap_path = tmp_path / "test.pcap"

    packets = [
        Ether() / IP(dst="127.0.0.1") / TCP(dport=80),
        Ether() / IP(dst="127.0.0.1") / TCP(dport=443),
    ]

    wrpcap(str(pcap_path), packets)

    reader = OfflinePcapReader(pcap_path)
    captured_packets = list(reader.iter_packets())

    assert len(captured_packets) == 2
    assert captured_packets[0].haslayer(TCP)
    assert captured_packets[1].haslayer(TCP)


def test_missing_file_raises_error(tmp_path):
    """A missing PCAP should produce a clear error."""

    reader = OfflinePcapReader(tmp_path / "missing.pcap")

    with pytest.raises(PacketCaptureError, match="does not exist"):
        list(reader.iter_packets())


def test_empty_file_raises_error(tmp_path):
    """A zero-byte PCAP should produce a clear error."""

    pcap_path = tmp_path / "empty.pcap"
    pcap_path.touch()

    reader = OfflinePcapReader(pcap_path)

    with pytest.raises(PacketCaptureError, match="is empty"):
        list(reader.iter_packets())


def test_directory_path_raises_error(tmp_path):
    """A directory must not be treated as a PCAP file."""

    reader = OfflinePcapReader(tmp_path)

    with pytest.raises(PacketCaptureError, match="not a file"):
        list(reader.iter_packets())


def test_invalid_pcap_raises_error(tmp_path):
    """An invalid capture should produce a clear error."""

    pcap_path = tmp_path / "invalid.pcap"
    pcap_path.write_bytes(b"this is not a valid PCAP file")

    reader = OfflinePcapReader(pcap_path)

    with pytest.raises(PacketCaptureError):
        list(reader.iter_packets())
