
class ConnectionTracker:
    def __init__(self):
        self.flows = {}

    def get_or_create_flow(self, key):
        if key not in self.flows:
            self.flows[key] = {
                'packets': 0,
                'bytes': 0,
                'blocked': False
            }
        return self.flows[key]
