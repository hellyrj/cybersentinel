
"""Layer 2, 3, and 4 protocol parsing for the Blue Team."""

from dataclasses import dataclass
from typing import Literal

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Packet


class PacketParsingError(ValueError):
    """Raised when a packet cannot be parsed."""


@dataclass(frozen=True, slots=True)
class ParsedPacket:
    """Normalized observations extracted from a network packet."""

    source_mac: str | None
    destination_mac: str | None

    source_ip: str
    destination_ip: str

    transport_protocol: Literal["TCP", "UDP", "ICMP", "OTHER"]

    source_port: int | None
    destination_port: int | None

    tcp_flags: tuple[str, ...]
    tcp_sequence_number: int | None
    tcp_acknowledgment_number: int | None
    tcp_payload: bytes

    packet_length: int
    timestamp: float


class ProtocolParser:
    """Extracts Ethernet, IP, and transport-layer information."""

    TCP_FLAG_NAMES = {
        "F": "FIN",
        "S": "SYN",
        "R": "RST",
        "P": "PSH",
        "A": "ACK",
        "U": "URG",
        "E": "ECE",
        "C": "CWR",
    }

    def parse(self, packet: Packet) -> ParsedPacket:
        """Parse one Scapy packet into normalized observations."""

        if not isinstance(packet, Packet):
            raise PacketParsingError("Input must be a Scapy Packet.")

        source_mac = None
        destination_mac = None

        if packet.haslayer(Ether):
            ethernet = packet[Ether]

            source_mac = (
                ethernet.src.lower() if ethernet.src else None
            )
            destination_mac = (
                ethernet.dst.lower() if ethernet.dst else None
            )

        if packet.haslayer(IP):
            ip_layer = packet[IP]
            source_ip = ip_layer.src
            destination_ip = ip_layer.dst

        elif packet.haslayer("IPv6"):
            ip_layer = packet["IPv6"]
            source_ip = ip_layer.src
            destination_ip = ip_layer.dst

        else:
            raise PacketParsingError(
                "Packet does not contain an IPv4 or IPv6 layer."
            )

        source_port = None
        destination_port = None
        tcp_flags: tuple[str, ...] = ()

        tcp_sequence_number = None
        tcp_acknowledgment_number = None
        tcp_payload = b""

        if packet.haslayer(TCP):
            transport_protocol = "TCP"
            transport_layer = packet[TCP]

            source_port = int(transport_layer.sport)
            destination_port = int(transport_layer.dport)

            raw_flags = str(transport_layer.flags)

            tcp_flags = tuple(
                self.TCP_FLAG_NAMES[flag]
                for flag in raw_flags
                if flag in self.TCP_FLAG_NAMES
            )

            tcp_sequence_number = int(transport_layer.seq)
            tcp_acknowledgment_number = int(transport_layer.ack)
            tcp_payload = bytes(transport_layer.payload)

        elif packet.haslayer(UDP):
            transport_protocol = "UDP"
            transport_layer = packet[UDP]

            source_port = int(transport_layer.sport)
            destination_port = int(transport_layer.dport)

        elif packet.haslayer(ICMP) or (
            packet.haslayer("IPv6")
            and packet["IPv6"].nh == 58
        ):
            transport_protocol = "ICMP"

        else:
            transport_protocol = "OTHER"

        return ParsedPacket(
            source_mac=source_mac,
            destination_mac=destination_mac,
            source_ip=source_ip,
            destination_ip=destination_ip,
            transport_protocol=transport_protocol,
            source_port=source_port,
            destination_port=destination_port,
            tcp_flags=tcp_flags,
            tcp_sequence_number=tcp_sequence_number,
            tcp_acknowledgment_number=tcp_acknowledgment_number,
            tcp_payload=tcp_payload,
            packet_length=len(packet),
            timestamp=float(packet.time),
        )
