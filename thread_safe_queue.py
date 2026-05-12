
from queue import Queue

class TSQueue:
    def __init__(self):
        self.queue = Queue()

    def push(self, item):
        self.queue.put(item)

    def pop(self):
        return self.queue.get()

    def size(self):
        return self.queue.qsize()
