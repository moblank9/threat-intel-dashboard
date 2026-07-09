import time
from collections import defaultdict
from threading import Lock

import psutil

from nids.utils import Alert, logger

MONITOR_INTERVAL = 2.0
SPIKE_MULTIPLIER = 3.0
HISTORY_SIZE = 30


class BandwidthDetector:
    def __init__(self):
        self._history: list[float] = []
        self._last_bytes = psutil.net_io_counters().bytes_total
        self._last_check = time.monotonic()
        self._lock = Lock()

    def analyze(self, _packet=None) -> Alert | None:
        now = time.monotonic()
        elapsed = now - self._last_check
        if elapsed < MONITOR_INTERVAL:
            return None

        counters = psutil.net_io_counters()
        current_bytes = counters.bytes_total
        with self._lock:
            bps = (current_bytes - self._last_bytes) / elapsed
            self._last_bytes = current_bytes
            self._last_check = now

            self._history.append(bps)
            if len(self._history) > HISTORY_SIZE:
                self._history.pop(0)

            if len(self._history) < 5:
                return None

            avg = sum(self._history[:-1]) / (len(self._history) - 1)
            threshold = avg * SPIKE_MULTIPLIER

            if avg > 0 and bps > threshold:
                logger.warning(
                    "Bandwidth spike: %.2f Mbps (avg %.2f Mbps)",
                    bps / 1_048_576, avg / 1_048_576,
                )
                return Alert(
                    alert_type="BANDWIDTH_SPIKE",
                    severity="MEDIUM",
                    src_ip="N/A",
                    dst_ip="N/A",
                    detail=(
                        f"Bandwidth spike: {bps/1_048_576:.2f} Mbps "
                        f"(threshold: {threshold/1_048_576:.2f} Mbps, "
                        f"average: {avg/1_048_576:.2f} Mbps)"
                    ),
                )

        return None
