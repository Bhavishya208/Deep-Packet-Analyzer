
from scapy.layers.inet import IP, TCP, UDP
from src.types import ParsedPacket

class PacketParser:
    @staticmethod
    def parse(raw_packet):
        packet = raw_packet.packet
        parsed = ParsedPacket()

        if packet.haslayer(IP):
            parsed.has_ip = True
            parsed.src_ip = packet[IP].src
            parsed.dest_ip = packet[IP].dst
            parsed.protocol = packet[IP].proto

        if packet.haslayer(TCP):
            parsed.has_tcp = True
            parsed.src_port = packet[TCP].sport
            parsed.dest_port = packet[TCP].dport
            parsed.payload_length = len(bytes(packet[TCP].payload))

        if packet.haslayer(UDP):
            parsed.has_udp = True
            parsed.src_port = packet[UDP].sport
            parsed.dest_port = packet[UDP].dport
            parsed.payload_length = len(bytes(packet[UDP].payload))

        return parsed
