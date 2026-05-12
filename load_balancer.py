
import threading

class LoadBalancer(threading.Thread):
    def __init__(self, input_queue, fast_paths):
        super().__init__(daemon=True)
        self.input_queue = input_queue
        self.fast_paths = fast_paths
        self.running = True

    def run(self):
        while self.running:
            packet = self.input_queue.pop()

            if packet is None:
                break

            idx = hash(packet['tuple']) % len(self.fast_paths)
            self.fast_paths[idx].input_queue.push(packet)
