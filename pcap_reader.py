
from scapy.all import rdpcap

class PcapReader:
    def __init__(self):
        self.packets = []
        self.index = 0

    def open(self, filename):
        self.packets = rdpcap(filename)
        self.index = 0
        return True

    def read_next_packet(self):
        if self.index >= len(self.packets):
            return None
        pkt = self.packets[self.index]
        self.index += 1
        return pkt

    def close(self):
        self.packets = []
