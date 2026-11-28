"""ABI for the R7-produced block-edge policy in the R9 compiler."""
from functools import lru_cache
import subprocess

from wire import FRAME


class FlowPolicy:
    def __init__(self, image):
        self.image = image

    @lru_cache(maxsize=256)
    def edge(self, expected_count, actual_count, compatible):
        words = [0] * 4096
        words[:3] = [expected_count, actual_count, int(compatible)]
        result = subprocess.run([self.image, "--flow"], input=FRAME.pack(*words),
                                capture_output=True, timeout=15)
        if result.stderr or result.returncode not in (0, 1) or len(result.stdout) != FRAME.size:
            raise RuntimeError("invalid native Core1 flow-policy response")
        reply = FRAME.unpack(result.stdout)
        if list(reply[:3]) != words[:3] or reply[10] != 1 - result.returncode:
            raise RuntimeError("inconsistent native Core1 flow-policy verdict")
        return bool(reply[10])

