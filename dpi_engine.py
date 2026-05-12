
from src.fast_path import FastPath
from src.load_balancer import LoadBalancer
from src.thread_safe_queue import TSQueue
from src.rule_manager import RuleManager

class DPIEngine:
    def __init__(self, num_fast_paths=4):
        self.input_queue = TSQueue()
        self.output_queue = TSQueue()
        self.rules = RuleManager()

        self.fast_paths = []

        for _ in range(num_fast_paths):
            fp = FastPath(TSQueue(), self.output_queue, self.rules)
            self.fast_paths.append(fp)

        self.lb = LoadBalancer(self.input_queue, self.fast_paths)

    def start(self):
        self.lb.start()

        for fp in self.fast_paths:
            fp.start()

    def submit(self, packet):
        self.input_queue.push(packet)
