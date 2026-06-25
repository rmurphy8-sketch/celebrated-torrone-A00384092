# Python Network Traffic Analyzer

A learning-focused command-line analyzer for Wireshark and tcpdump capture files. It parses real `.pcap` and `.pcapng` traffic with Scapy, prints clean tables, and explains common packet behavior such as TCP handshake packets, TCP resets, UDP traffic, and ICMP ping messages.

## Key Technologies

- Python 3
- Scapy for packet parsing
- Standard-library `argparse` for the CLI

## Project Structure

- `main.py` - CLI entry point and output flow
- `parser.py` - Scapy packet parsing and packet explanations
- `analyzer.py` - top talkers, protocol distribution, and capture summaries
- `utils.py` - table formatting and input validation helpers

## Install

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

On Windows PowerShell:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Usage

Analyze a capture:

```bash
python main.py captures/example.pcap
```

Filter by IP:

```bash
python main.py captures/example.pcap --ip 192.168.1.10
```

Filter by protocol:

```bash
python main.py captures/example.pcap --protocol tcp
```

Limit packet rows and top talkers:

```bash
python main.py captures/example.pcap --limit 50 --top 5
```

## Learning Notes

The analyzer intentionally keeps networking fields visible:

- Source and destination IPs come from the IPv4 header.
- TCP and UDP ports come from the transport layer and identify conversations between applications.
- ICMP has type/code values instead of ports because it is control traffic, not application transport.
- TCP flags are shown so SYN, SYN-ACK, ACK, FIN, and RST behavior can be tied back to connection setup and teardown.

## Extension Ideas

The current design keeps parsing, analysis, and display separate so later additions can fit cleanly:

- Live capture can be added beside `load_pcap`.
- Wireshark-like filtering can build on `filter_packets`.
- A dashboard can reuse `PacketRecord` and the analyzer functions without changing packet parsing.
