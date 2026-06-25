"""Analysis routines for parsed packet records."""

from __future__ import annotations

from collections import Counter

from parser import PacketRecord


def top_talkers(packets: list[PacketRecord], limit: int = 10) -> list[tuple[str, int]]:
    """Return IP addresses seen most often as sources or destinations.

    Counting both directions answers: "Which hosts are most involved in this
    capture?" A later version could split source-only and destination-only views.
    """

    counts: Counter[str] = Counter()
    for packet in packets:
        counts[packet.source_ip] += 1
        counts[packet.destination_ip] += 1
    return counts.most_common(limit)


def protocol_distribution(packets: list[PacketRecord]) -> list[tuple[str, int, float]]:
    """Return protocol counts and percentages."""

    total = len(packets)
    counts = Counter(packet.protocol for packet in packets)
    return [
        (protocol, count, (count / total * 100) if total else 0.0)
        for protocol, count in counts.most_common()
    ]


def traffic_summary(packets: list[PacketRecord]) -> dict[str, int]:
    """Return small capture-wide totals for the CLI summary."""

    unique_ips = {packet.source_ip for packet in packets} | {
        packet.destination_ip for packet in packets
    }
    return {
        "packets": len(packets),
        "unique_ips": len(unique_ips),
        "bytes": sum(packet.length for packet in packets),
    }
