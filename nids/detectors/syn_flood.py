from nids.utils import Alert, SlidingWindowCounter, logger

SYN_THRESHOLD = 100
WINDOW_SECONDS = 5.0


class SynFloodDetector:
    def __init__(self):
        self._counter = SlidingWindowCounter(window_seconds=WINDOW_SECONDS)

    def analyze(self, packet) -> Alert | None:
        if not packet.haslayer("IP") or not packet.haslayer("TCP"):
            return None
        tcp = packet["TCP"]
        ip = packet["IP"]

        flags = tcp.flags
        if flags & 0x02 and not (flags & 0x10):
            self._counter.add(key=ip.src)
            count = self._counter.count(key=ip.src)
            if count >= SYN_THRESHOLD and count % (SYN_THRESHOLD // 2) == 0:
                logger.warning(
                    "SYN flood suspect from %s — %d SYN packets in "
                    "the last %.0f seconds",
                    ip.src, count, WINDOW_SECONDS,
                )
                return Alert(
                    alert_type="SYN_FLOOD",
                    severity="CRITICAL",
                    src_ip=ip.src,
                    dst_ip=ip.dst,
                    detail=(
                        f"{count} bare SYN packets sent to {ip.dst} "
                        f"in {WINDOW_SECONDS:.0f}s"
                    ),
                )
        return None
