"""Command-line entry point for the learning-focused traffic analyzer."""

from __future__ import annotations

import argparse
import sys

from analyzer import protocol_distribution, top_talkers, traffic_summary
from parser import filter_packets, load_pcap
from utils import normalize_protocol, packet_rows, print_table, validate_pcap_path


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Analyze Wireshark/tcpdump .pcap files from a networking learner's point of view."
    )
    parser.add_argument("pcap", help="Path to a .pcap or .pcapng capture file")
    parser.add_argument("--ip", help="Show packets where this IP is source or destination")
    parser.add_argument(
        "--protocol",
        help="Filter by layer-4/control protocol: TCP, UDP, or ICMP",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=25,
        help="Maximum packet rows to display after filtering (default: 25)",
    )
    parser.add_argument(
        "--top",
        type=int,
        default=10,
        help="Number of top talkers to display (default: 10)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)

    try:
        pcap_path = validate_pcap_path(args.pcap)
        protocol = normalize_protocol(args.protocol)
        packets = load_pcap(pcap_path)
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1

    filtered_packets = filter_packets(packets, ip_address=args.ip, protocol=protocol)
    summary = traffic_summary(filtered_packets)

    print("\nCapture summary")
    print_table(
        ["Packets", "Unique IPs", "Bytes"],
        [[summary["packets"], summary["unique_ips"], summary["bytes"]]],
    )

    print("\nPackets")
    visible_packets = filtered_packets[: max(args.limit, 0)]
    if visible_packets:
        print_table(
            ["#", "Source IP", "Destination IP", "Protocol", "Ports", "Flags", "Bytes", "Explanation"],
            packet_rows(visible_packets),
        )
    else:
        print("No IPv4 TCP/UDP/ICMP packets matched the current filters.")

    print("\nTop talkers")
    talkers = top_talkers(filtered_packets, limit=max(args.top, 0))
    if talkers:
        print_table(["IP address", "Packets seen"], talkers)
    else:
        print("No talkers to display.")

    print("\nProtocol distribution")
    distribution_rows = [
        [protocol_name, count, f"{percentage:.1f}%"]
        for protocol_name, count, percentage in protocol_distribution(filtered_packets)
    ]
    if distribution_rows:
        print_table(["Protocol", "Packets", "Share"], distribution_rows)
    else:
        print("No protocol data to display.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
