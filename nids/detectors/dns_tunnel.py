from collections import defaultdict
from datetime import datetime

from nids.utils import Alert, logger

LARGE_DNS_BYTES = 512
MAX_TUNNEL_RATE = 30
WINDOW_SECONDS = 30.0


class DnsTunnelDetector:
    def __init__(self):
        self._query_counts: dict[str, int] = defaultdict(int)
        self._large_responses: list[tuple[str, str, int]] = []
        self._window_start = datetime.now()

    def analyze(self, packet) -> Alert | None:
        if not packet.haslayer("IP") or not packet.haslayer("UDP"):
            return None
        udp = packet["UDP"]
        if udp.sport != 53 and udp.dport != 53:
            return None

        ip = packet["IP"]
        now = datetime.now()
        elapsed = (now - self._window_start).total_seconds()

        if elapsed > WINDOW_SECONDS:
            self._query_counts.clear()
            self._large_responses.clear()
            self._window_start = now
            elapsed = 0.0

        if packet.haslayer("DNS"):
            dns = packet["DNS"]
            query_name = None
            if dns.qd and hasattr(dns.qd, "qname"):
                try:
                    query_name = dns.qd.qname.decode("utf-8", errors="replace")
                except Exception:
                    query_name = str(dns.qd.qname)

            pkt_len = len(packet)
            if pkt_len > LARGE_DNS_BYTES:
                self._large_responses.append((ip.src, ip.dst, pkt_len))

            if query_name:
                self._query_counts[query_name] += 1

            alerts = []

            if pkt_len > LARGE_DNS_BYTES and len(self._large_responses) >= 3:
                alerts.append(Alert(
                    alert_type="DNS_TUNNEL",
                    severity="HIGH",
                    src_ip=ip.src,
                    dst_ip=ip.dst,
                    detail=(
                        f"{len(self._large_responses)} large DNS responses "
                        f"(>{LARGE_DNS_BYTES}B) in {elapsed:.0f}s — "
                        f"possible data exfiltration"
                    ),
                ))

            if query_name:
                qcount = self._query_counts[query_name]
                if qcount >= MAX_TUNNEL_RATE:
                    alerts.append(Alert(
                        alert_type="DNS_TUNNEL",
                        severity="MEDIUM",
                        src_ip=ip.src,
                        dst_ip=ip.dst,
                        detail=(
                            f"High DNS query rate for '{query_name}' "
                            f"({qcount} queries in {elapsed:.0f}s)"
                        ),
                    ))

            if alerts:
                combined = alerts[0]
                for a in alerts[1:]:
                    combined.detail += "; " + a.detail
                return combined

        return None
