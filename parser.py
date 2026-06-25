"""Packet parsing for the network traffic analyzer.

This module translates Scapy packet objects into small Python records that are
easy to analyze and print. The comments intentionally connect code fields to
networking concepts a CCNA learner sees in Wireshark.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Optional

from scapy.all import ICMP, IP, TCP, UDP, PcapReader  # type: ignore


@dataclass(frozen=True)
class PacketRecord:
    """A simplified view of one IPv4 packet from a capture file."""

    number: int
    timestamp: float
    source_ip: str
    destination_ip: str
    protocol: str
    source_port: Optional[int]
    destination_port: Optional[int]
    flags: str
    length: int
    explanation: str


def load_pcap(path: str) -> list[PacketRecord]:
    """Load a .pcap/.pcapng file and return parsed IPv4 packet records.

    PcapReader streams packets instead of loading the entire capture into
    memory at once. The returned list keeps the analyzer simple for learners and
    can later be replaced by a generator for live capture or very large files.
    """

    records: list[PacketRecord] = []
    with PcapReader(path) as packets:
        for packet_number, packet in enumerate(packets, start=1):
            record = parse_packet(packet_number, packet)
            if record:
                records.append(record)
    return records


def parse_packet(packet_number: int, packet: object) -> Optional[PacketRecord]:
    """Convert a Scapy packet into a PacketRecord when it contains IPv4."""

    if IP not in packet:
        # Ethernet frames can carry ARP, IPv6, LLDP, and other traffic. This
        # beginner analyzer focuses on IPv4 because it maps directly to the
        # common CCNA packet fields: source IP, destination IP, and protocol.
        return None

    ip_layer = packet[IP]
    protocol = _protocol_name(packet)
    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    flags = ""

    # In TCP/IP, IP addresses belong to layer 3. TCP and UDP ports belong to
    # layer 4 and identify applications or services such as SSH, DNS, or HTTPS.
    if TCP in packet:
        tcp_layer = packet[TCP]
        source_port = int(tcp_layer.sport)
        destination_port = int(tcp_layer.dport)
        flags = str(tcp_layer.flags)
    elif UDP in packet:
        udp_layer = packet[UDP]
        source_port = int(udp_layer.sport)
        destination_port = int(udp_layer.dport)
    elif ICMP in packet:
        icmp_layer = packet[ICMP]
        flags = f"type={int(icmp_layer.type)} code={int(icmp_layer.code)}"

    return PacketRecord(
        number=packet_number,
        timestamp=float(packet.time),
        source_ip=str(ip_layer.src),
        destination_ip=str(ip_layer.dst),
        protocol=protocol,
        source_port=source_port,
        destination_port=destination_port,
        flags=flags,
        length=len(packet),
        explanation=explain_packet(packet),
    )


def filter_packets(
    packets: Iterable[PacketRecord],
    ip_address: Optional[str] = None,
    protocol: Optional[str] = None,
) -> list[PacketRecord]:
    """Filter records by endpoint IP and/or protocol name."""

    protocol_filter = protocol.upper() if protocol else None
    filtered: list[PacketRecord] = []

    for packet in packets:
        matches_ip = (
            not ip_address
            or packet.source_ip == ip_address
            or packet.destination_ip == ip_address
        )
        matches_protocol = not protocol_filter or packet.protocol == protocol_filter

        if matches_ip and matches_protocol:
            filtered.append(packet)

    return filtered


def explain_packet(packet: object) -> str:
    """Return a short learning-oriented explanation for a packet."""

    if TCP in packet:
        flags = str(packet[TCP].flags)
        if flags == "S":
            return "This is a TCP handshake packet: SYN asks to start a connection."
        if flags == "SA":
            return "This is a TCP handshake packet: SYN-ACK accepts and acknowledges."
        if flags == "A":
            return "This TCP ACK usually confirms received data or handshake progress."
        if "F" in flags:
            return "This TCP FIN packet is part of gracefully closing a connection."
        if "R" in flags:
            return "This TCP RST packet resets or refuses a connection."
        return "This is TCP traffic, which provides reliable transport with ports."

    if UDP in packet:
        return "This is UDP traffic: connectionless transport used by DNS, DHCP, voice, and video."

    if ICMP in packet:
        icmp_layer = packet[ICMP]
        if int(icmp_layer.type) == 8:
            return "This is an ICMP echo request, like the packet sent by ping."
        if int(icmp_layer.type) == 0:
            return "This is an ICMP echo reply, like the response received by ping."
        return "This is ICMP control traffic used for reachability and network errors."

    return "This is IPv4 traffic using a protocol outside TCP, UDP, and ICMP."


def _protocol_name(packet: object) -> str:
    if TCP in packet:
        return "TCP"
    if UDP in packet:
        return "UDP"
    if ICMP in packet:
        return "ICMP"
    return f"IP-{int(packet[IP].proto)}"
