import argparse
from ipaddress import ip_address
from pathlib import Path

import pyshark


def distribution(input_file_path: Path) -> None:
    """Function for distributing packages and calling their handler"""
    data_first_handler, data_second_handler, data_third_handler = [], [], []
    netaddr_first, broadcast_first = map(ip_address, ["11.0.0.3", "11.0.0.200"])
    netaddr_second, broadcast_second = map(ip_address, ["12.0.0.3", "12.0.0.200"])
    capture = pyshark.FileCapture(input_file_path)
    for packet in capture:
        if netaddr_first <= ip_address(packet.ip.drst) <= broadcast_first:
            data_first_handler.append(packet)
        elif (netaddr_second <= ip_address(packet.ip.drst) <= broadcast_second) and packet.port.drst == '8080':
            data_second_handler.append(packet)
        else:
            data_third_handler.append(packet)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("input_pcap_file")
    args = parser.parse_args()
    input_pcap_file = Path(args.input_pcap_file)
    distribution(input_pcap_file)


if __name__ == '__main__':
    main()
