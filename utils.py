"""CLI helpers for table formatting and argument validation."""

from __future__ import annotations

from pathlib import Path
from typing import Iterable, Sequence

from parser import PacketRecord


SUPPORTED_PROTOCOLS = {"TCP", "UDP", "ICMP"}


def validate_pcap_path(path: str) -> str:
    """Return a usable path or raise ValueError with a CLI-friendly message."""

    pcap_path = Path(path)
    if not pcap_path.exists():
        raise ValueError(f"Capture file not found: {path}")
    if not pcap_path.is_file():
        raise ValueError(f"Capture path is not a file: {path}")
    return str(pcap_path)


def normalize_protocol(protocol: str | None) -> str | None:
    if protocol is None:
        return None

    normalized = protocol.upper()
    if normalized not in SUPPORTED_PROTOCOLS:
        allowed = ", ".join(sorted(SUPPORTED_PROTOCOLS))
        raise ValueError(f"Unsupported protocol '{protocol}'. Use one of: {allowed}")
    return normalized


def print_table(headers: Sequence[str], rows: Iterable[Sequence[object]]) -> None:
    """Print a simple fixed-width CLI table without external dependencies."""

    row_strings = [[str(cell) for cell in row] for row in rows]
    header_strings = [str(header) for header in headers]
    widths = [
        max(len(header_strings[index]), *(len(row[index]) for row in row_strings))
        if row_strings
        else len(header_strings[index])
        for index in range(len(header_strings))
    ]

    header_line = "  ".join(
        header_strings[index].ljust(widths[index]) for index in range(len(headers))
    )
    divider = "  ".join("-" * width for width in widths)

    print(header_line)
    print(divider)
    for row in row_strings:
        print("  ".join(row[index].ljust(widths[index]) for index in range(len(row))))


def packet_rows(packets: list[PacketRecord]) -> list[list[object]]:
    """Map PacketRecord objects to display columns."""

    return [
        [
            packet.number,
            packet.source_ip,
            packet.destination_ip,
            packet.protocol,
            _port_pair(packet),
            packet.flags or "-",
            packet.length,
            packet.explanation,
        ]
        for packet in packets
    ]


def _port_pair(packet: PacketRecord) -> str:
    if packet.source_port is None or packet.destination_port is None:
        return "-"
    return f"{packet.source_port} -> {packet.destination_port}"
