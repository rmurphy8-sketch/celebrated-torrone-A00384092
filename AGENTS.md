# Agent Notes

This project is a Python CLI for analyzing packet captures. It is intentionally not a web application, even though it lives in a Netlify project workspace, because the user requested a local learning tool for networking.

## Architecture

- `main.py` owns CLI arguments, orchestration, and printed output.
- `parser.py` owns Scapy integration and converts packet objects into `PacketRecord` dataclasses.
- `analyzer.py` owns aggregate analysis such as top talkers and protocol distribution.
- `utils.py` owns CLI table formatting and validation helpers.
- `requirements.txt` lists the runtime dependency on Scapy.

## Coding Conventions

Keep networking details explicit in the code. Comments should explain how fields map to TCP/IP concepts when that helps a learner understand what they are seeing in Wireshark.

Avoid adding a web UI, database, local persistence, or broad abstractions unless a later request explicitly asks for them. The current in-memory list of parsed packets is appropriate because the tool analyzes a user-provided capture during one CLI run and does not persist application data.

When extending the tool, keep module boundaries clear:

- Add new capture sources in `parser.py`.
- Add new summaries in `analyzer.py`.
- Add CLI options and display flow in `main.py`.
- Add formatting or validation helpers in `utils.py`.
