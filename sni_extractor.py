
import dpkt

class SNIExtractor:
    @staticmethod
    def extract(payload):
        try:
            records, _ = dpkt.ssl.tls_multi_factory(payload)

            for record in records:
                if record.type != 22:
                    continue

                handshake = dpkt.ssl.TLSHandshake(record.data)

                if isinstance(handshake.data, dpkt.ssl.TLSClientHello):
                    hello = handshake.data

                    if hasattr(hello, 'extensions'):
                        for ext_type, ext_data in hello.extensions:
                            if ext_type == 0:
                                return ext_data[5:].decode(errors='ignore')

        except Exception:
            return None

        return None

class HTTPHostExtractor:
    @staticmethod
    def extract(payload):
        try:
            text = payload.decode(errors='ignore')

            for line in text.split('\r\n'):
                if line.lower().startswith('host:'):
                    return line.split(':', 1)[1].strip()

        except Exception:
            return None

        return None
