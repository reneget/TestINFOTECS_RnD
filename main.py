import argparse
import sys
from pathlib import Path

import pyshark


def distribution(input_file_path: Path) -> None:
    """Function for distributing packages and calling their handler"""
    data_first_handler, data_second_handler, data_third_handler = [], [], []
    capture = pyshark.FileCapture(input_file_path)
    for packet in capture:
        sys.stdout.write(packet.ip.src)
        break


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("input_pcap_file")
    args = parser.parse_args()
    input_pcap_file = Path(args.input_pcap_file)
    distribution(input_pcap_file)


if __name__ == '__main__':
    main()
