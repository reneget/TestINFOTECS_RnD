# TestINFOTECS_RnD

Test work for the Infotecs RnD position: a Python prototype that reads a
`.pcap` capture with `pyshark`, splits packets into three streams and runs a
separate handler for each stream.

## Requirements

- Python 3.9+
- `tshark` installed and available in `PATH` (required by `pyshark` for reading
  captures)
- Python dependencies from `requirements.txt`:

```bash
pip install -r requirements.txt
```

## Usage

Pass the path to the input `.pcap` file:

```bash
python3 main.py test.pcap
```

The script starts three handlers in threads. Each tries to convert the packets
back with Scapy and writes its own output file next to the current directory:

| File | Handler |
|---|---|
| `result_1.pcap` | packets for `11.0.0.3`–`11.0.0.200`; packets with `ip.drst == '7070'` are skipped |
| `result_2.pcap` | packets for `12.0.0.3`–`12.0.0.200` with `port.drst == '8080'`; payloads are truncated at the `78` component for TCP, UDP, RTP and SCTP |
| `result_3.pcap` | all remaining packets; UDP packets with equal source and destination ports are reported to stdout |

`pyshark` is used for parsing, and `scapy` is used to write the resulting PCAP
files (`pyshark` itself cannot write PCAPs, so packets are converted through
`pyshark_to_scapy`).

## Notes

- Output file names are fixed, so run the script in a separate working
  directory if you need to keep captures from several runs.
- The processing rules are part of the test task and are intentionally simple.
- The code assumes valid IP packets in the input; captures with non-IP frames
  may raise during player iteration.

## Project layout

```text
main.py           # CLI entry point, packet routing and handlers
requirements.txt  # Python dependencies (pyshark, scapy, ...)
LICENSE           # MIT License
```

## Author

- [Sergey Kytenkin (reneget)](https://github.com/reneget)

## License

MIT License — see [LICENSE](LICENSE).
