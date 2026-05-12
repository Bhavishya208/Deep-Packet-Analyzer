from scapy.all import *

pkt = IP(dst='8.8.8.8')/TCP(dport=443)
wrpcap('test_dpi.pcap', [pkt])
print('Generated test_dpi.pcap')
