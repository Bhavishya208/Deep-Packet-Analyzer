
import threading

from src.sni_extractor import SNIExtractor, HTTPHostExtractor
from src.types import AppType, sni_to_app_type

class FastPath(threading.Thread):
    def __init__(self, input_queue, output_queue, rules):
        super().__init__(daemon=True)
        self.input_queue = input_queue
        self.output_queue = output_queue
        self.rules = rules
        self.running = True

    def run(self):
        while self.running:
            packet = self.input_queue.pop()

            if packet is None:
                break

            parsed = packet['parsed']
            payload = packet.get('payload', b'')

            app = AppType.UNKNOWN
            sni = ''

            if parsed.has_tcp and parsed.dest_port == 443:
                sni = SNIExtractor.extract(payload)
                app = sni_to_app_type(sni) if sni else AppType.HTTPS

            elif parsed.has_tcp and parsed.dest_port == 80:
                host = HTTPHostExtractor.extract(payload)
                if host:
                    sni = host
                    app = sni_to_app_type(host)
                else:
                    app = AppType.HTTP

            blocked = self.rules.is_blocked(parsed.src_ip, app, sni)

            packet['app'] = app
            packet['sni'] = sni
            packet['blocked'] = blocked

            if not blocked:
                self.output_queue.push(packet)
