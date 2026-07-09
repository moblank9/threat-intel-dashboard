from collections import defaultdict
from datetime import datetime

from nids.utils import Alert, SlidingWindowCounter, logger

SCAN_THRESHOLD = 20
WINDOW_SECONDS = 10.0


class PortScanDetector:
    def __init__(self):
        self._counter = SlidingWindowCounter(window_seconds=WINDOW_SECONDS)
        self._ports_seen: dict[str, set[int]] = defaultdict(set)

    def analyze(self, packet) -> Alert | None:
        if not packet.haslayer("IP"):
            return None
        ip = packet["IP"]
        src = ip.src

        if packet.haslayer("TCP"):
            dport = packet["TCP"].dport
        elif packet.haslayer("UDP"):
            dport = packet["UDP"].dport
        else:
            return None

        self._counter.add(key=src)
        self._ports_seen[src].add(dport)

        count = self._counter.count(key=src)
        if count > SCAN_THRESHOLD and count % SCAN_THRESHOLD == 0:
            ports = sorted(self._ports_seen[src])
            logger.warning(
                "Port scan detected from %s — %d packets to %d unique ports "
                "in the last %.0f seconds",
                src, count, len(ports), WINDOW_SECONDS,
            )
            return Alert(
                alert_type="PORT_SCAN",
                severity="HIGH",
                src_ip=src,
                dst_ip=ip.dst,
                detail=(
                    f"Scanned {len(ports)} unique ports "
                    f"(e.g. {ports[:10]}{'...' if len(ports) > 10 else ''}) "
                    f"over {count} packets in {WINDOW_SECONDS:.0f}s"
                ),
            )

        return None

    def reset(self, src_ip: str | None = None) -> None:
        if src_ip:
            self._ports_seen.pop(src_ip, None)
        else:
            self._ports_seen.clear()
