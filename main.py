from ftplib import FTP
from ipaddress import ip_address
from pathlib import Path

import pyshark
from scapy.all import *
from scapy.layers.dns import DNS
from scapy.layers.http import HTTP
from scapy.layers.inet import *
from scapy.layers.l2 import ARP
from scapy.layers.rtp import RTP
from scapy.layers.sctp import SCTP


def pyshark_to_scapy(packet):
    """A utility for converting a packet into a format that can be written"""
    # Столкнулся с проблемой того что pyshark не умеет записывать данные в
    # файлы pcap, пришлось колхозить, если не пройдёт код ревью, перепишу с нуля на scapy -_-
    scapy_packet = None
    if 'IP' in packet:
        if 'TCP' in packet:
            scapy_packet = IP(src=packet.ip.src, dst=packet.ip.dst) / \
                           TCP(sport=int(packet.tcp.srcport), dport=int(packet.tcp.dstport)) / \
                           Raw(load=bytes(packet.tcp.payload))
        elif 'UDP' in packet:
            scapy_packet = IP(src=packet.ip.src, dst=packet.ip.dst) / \
                           UDP(sport=int(packet.udp.srcport), dport=int(packet.udp.dstport)) / \
                           Raw(load=bytes(packet.udp.payload))
        elif 'ICMP' in packet:
            scapy_packet = IP(src=packet.ip.src, dst=packet.ip.dst) / \
                           ICMP(type=int(packet.icmp.type), code=int(packet.icmp.code))
        elif 'HTTP' in packet:
            scapy_packet = IP(src=packet.ip.src, dst=packet.ip.dst) / \
                           HTTP(type=int(packet.http.type), code=int(packet.http.code))
        elif 'FTP' in packet:
            scapy_packet = IP(src=packet.ip.src, dst=packet.ip.dst) / \
                           FTP(type=int(packet.ftp.type), code=int(packet.ftp.code))
        elif 'DNS' in packet:
            scapy_packet = IP(src=packet.ip.src, dst=packet.ip.dst) / \
                           DNS(type=int(packet.dns.type), code=int(packet.dns.code))
        elif 'SCTP' in packet:
            scapy_packet = IP(src=packet.ip.src, dst=packet.ip.dst) / \
                           SCTP(type=int(packet.sctp.type), code=int(packet.sctp.code))
        elif 'RTP' in packet:
            scapy_packet = IP(src=packet.ip.src, dst=packet.ip.dst) / \
                           RTP(type=int(packet.rtp.type), code=int(packet.rtp.code))
        else:
            scapy_packet = IP(src=packet.ip.src, dst=packet.ip.dst) / Raw(load=bytes(packet.ip.payload))

    # Проверяем на наличие ARP
    elif 'ARP' in packet:
        scapy_packet = ARP(hwsrc=packet.arp.src_hw_mac, psrc=packet.arp.src_proto_ipv4,
                           hwdst=packet.arp.dst_hw_mac, pdst=packet.arp.dst_proto_ipv4, op=packet.arp.opcode)

    if scapy_packet:
        return scapy_packet
    else:
        print('Ошибка перевода формата, пакет: ' + packet)
        return None


def distribution(input_file_path: Path) -> None:
    """Function for distributing packages and calling their handler"""
    data_first_handler, data_second_handler, data_third_handler = [], [], []
    netaddr_first, broadcast_first = map(ip_address, ["11.0.0.3", "11.0.0.200"])
    netaddr_second, broadcast_second = map(ip_address, ["12.0.0.3", "12.0.0.200"])
    capture = pyshark.FileCapture(input_file_path)
    for packet in capture:
        if netaddr_first <= ip_address(packet.ip.dst) <= broadcast_first:
            data_first_handler.append(packet)
        elif (netaddr_second <= ip_address(packet.ip.dst) <= broadcast_second) and packet.port.drst == '8080':
            data_second_handler.append(packet)
        else:
            data_third_handler.append(packet)
    # asyncio.gather(
    #     first_handler(data_first_handler),
    #     second_handler(data_second_handler),
    #     third_handler(data_third_handler)
    # )
    Thread(target=first_handler, args=data_first_handler).start()
    Thread(target=second_handler, args=data_second_handler).start()
    Thread(target=third_handler, args=data_third_handler).start()


def first_handler(data: list) -> None:
    """The first function for processing sorted packages"""
    completed_processing = []
    for packet in enumerate(data, 1):
        if packet[1].ip.drst == '7070':
            sys.stdout.write(f'Обработчик 1: пакет под номером {packet[0]} игнорируется')
        else:
            completed_processing.append(packet[1])
    wrpcap(
        'result_1.pcap',
        list(filter(lambda x: x is not None, list(map(pyshark_to_scapy, completed_processing))))
    )


def second_handler(data: list) -> None:
    """The second function for processing sorted packages"""
    completed_processing = []
    for packet in data:
        if packet.layers[-1].layer_name == 'tcp':
            tcp_data_bytes = packet.tcp.segment_data.split(':')
            if '78' in tcp_data_bytes:
                new_payload = ':'.join(packet.tcp.payload.split(':')[:tcp_data_bytes.index('78') + 1])
                new_packet = IP(src=packet.ip.src, dst=packet.ip.dst) / \
                             TCP(sport=int(packet.tcp.srcport), dport=int(packet.tcp.dstport)) / \
                             Raw(load=new_payload)
                completed_processing.append(new_packet)
            else:
                completed_processing.append(packet)
        elif packet.layers[-1].layer_name == 'udp':
            udp_data_bytes = packet.udp.payload.split(':')
            if '78' in udp_data_bytes:
                new_payload = ':'.join(packet.udp.payload.split(':')[:udp_data_bytes.index('78') + 1])
                new_packet = IP(src=packet.ip.src, dst=packet.ip.dst) / \
                             UDP(sport=int(packet.udp.srcport), dport=int(packet.udp.dstport)) / \
                             Raw(load=new_payload)
                completed_processing.append(new_packet)
            else:
                completed_processing.append(packet)
        elif packet.layers[-1].layer_name == 'rtp':
            rtp_data_bytes = packet.rtp.payload.split(':')
            if '78' in rtp_data_bytes:
                new_payload = ':'.join(packet.rtp.payload.split(':')[:rtp_data_bytes.index('78') + 1])
                new_packet = IP(src=packet.ip.src, dst=packet.ip.dst) / \
                             RTP(sport=int(packet.rtp.srcport), dport=int(packet.rtp.dstport)) / \
                             Raw(load=new_payload)
                completed_processing.append(new_packet)
            else:
                completed_processing.append(packet)
        elif packet.layers[-1].layer_name == 'sctp':
            sctp_data_bytes = packet.sctp.payload.split(':')
            if '78' in sctp_data_bytes:
                new_payload = ':'.join(packet.sctp.payload.split(':')[:sctp_data_bytes.index('78') + 1])
                new_packet = IP(src=packet.ip.src, dst=packet.ip.dst) / \
                             SCTP(sport=int(packet.sctp.srcport), dport=int(packet.sctp.dstport)) / \
                             Raw(load=new_payload)
                completed_processing.append(new_packet)
            else:
                completed_processing.append(packet)
        else:
            completed_processing.append(packet)
    wrpcap(
        'result_2.pcap',
        list(filter(lambda x: x is not None, list(map(pyshark_to_scapy, completed_processing))))
    )


def third_handler(data: list) -> None:
    """The third function for processing sorted packages"""
    completed_processing = []
    for packet in data:
        if packet.layers[-1].layer_name == 'tcp' and int(time.time()) % 2:
            if pyshark_to_scapy(packet):
                completed_processing.append(packet)
        elif packet.layers[-1].layer_name == 'udp':
            if packet.udp.srcport == packet.udp.dstport:
                sys.stdout.write(f'Обработчик 2: Найдено совпадение port = {packet.udp.srcport}')
    wrpcap(
        'result_3.pcap',
        list(filter(lambda x: x is not None, list(map(pyshark_to_scapy, completed_processing))))
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("input_pcap_file")
    args = parser.parse_args()
    input_pcap_file = Path(args.input_pcap_file)
    distribution(input_pcap_file)


if __name__ == '__main__':
    main()
