
import argparse
from collections import defaultdict
from scapy.layers.inet import TCP

from src.pcap_reader import PcapReader
from src.packet_parser import PacketParser
from src.types import RawPacket, AppType, sni_to_app_type
from src.sni_extractor import SNIExtractor, HTTPHostExtractor
from src.rule_manager import RuleManager

def main():
    parser = argparse.ArgumentParser()

    parser.add_argument('input_pcap')
    parser.add_argument('output_pcap')

    parser.add_argument('--block-ip', action='append', default=[])
    parser.add_argument('--block-app', action='append', default=[])
    parser.add_argument('--block-domain', action='append', default=[])

    args = parser.parse_args()

    rules = RuleManager()

    for ip in args.block_ip:
        rules.block_ip(ip)

    for app in args.block_app:
        rules.block_app(app)

    for domain in args.block_domain:
        rules.block_domain(domain)

    reader = PcapReader()
    reader.open(args.input_pcap)

    stats = defaultdict(int)

    total_packets = 0
    forwarded = 0
    dropped = 0

    while True:
        pkt = reader.read_next_packet()

        if pkt is None:
            break

        raw = RawPacket(pkt)
        parsed = PacketParser.parse(raw)

        total_packets += 1

        app = AppType.UNKNOWN
        sni = ''

        try:
            payload = bytes(pkt[TCP].payload)
        except Exception:
            payload = b''

        if parsed.has_tcp and parsed.dest_port == 443:
            sni = SNIExtractor.extract(payload)

            if sni:
                app = sni_to_app_type(sni)
            else:
                app = AppType.HTTPS

        elif parsed.has_tcp and parsed.dest_port == 80:
            host = HTTPHostExtractor.extract(payload)

            if host:
                sni = host
                app = sni_to_app_type(host)
            else:
                app = AppType.HTTP

        blocked = rules.is_blocked(parsed.src_ip, app, sni)

        stats[app.name] += 1

        if blocked:
            dropped += 1
        else:
            forwarded += 1

    print('=' * 60)
    print('DPI ENGINE REPORT')
    print('=' * 60)

    print(f'Total Packets : {total_packets}')
    print(f'Forwarded     : {forwarded}')
    print(f'Dropped       : {dropped}')

    print('\nAPPLICATION BREAKDOWN')

    for app, count in stats.items():
        print(f'{app:<15} {count}')

if __name__ == '__main__':
    main()
