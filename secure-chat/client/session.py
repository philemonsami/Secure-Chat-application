import time

class ClientSession:
    def __init__(self):
        self.username = None
        self.connected = False
        self.last_msg_timestamp = 0

    def update_timestamp(self, ts: int):
        self.last_msg_timestamp = ts

    def is_fresh(self, ts: int, max_delay: int = 60) -> bool:
        """Verify timestamp to prevent replay attacks."""
        current = int(time.time())
        # Message can't be too far in the past or future
        if abs(current - ts) > max_delay:
            return False
            
        return True
