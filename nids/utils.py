import ipaddress
import logging
from datetime import datetime, timedelta
from threading import Lock

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("nids")


class Alert:
    def __init__(self, alert_type: str, severity: str, src_ip: str, dst_ip: str,
                 detail: str, timestamp: datetime | None = None):
        self.alert_type = alert_type
        self.severity = severity  # LOW, MEDIUM, HIGH, CRITICAL
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.detail = detail
        self.timestamp = timestamp or datetime.now()

    def __repr__(self) -> str:
        return (f"[{self.timestamp.isoformat()}] [{self.severity}] "
                f"{self.alert_type}: {self.detail} "
                f"({self.src_ip} -> {self.dst_ip})")

    def to_dict(self) -> dict:
        return {
            "timestamp": self.timestamp.isoformat(),
            "type": self.alert_type,
            "severity": self.severity,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "detail": self.detail,
        }


class SlidingWindowCounter:
    def __init__(self, window_seconds: float = 60.0):
        self.window = timedelta(seconds=window_seconds)
        self._entries: list[tuple[datetime, str]] = []
        self._lock = Lock()

    def add(self, key: str, timestamp: datetime | None = None) -> None:
        ts = timestamp or datetime.now()
        with self._lock:
            self._entries.append((ts, key))
            self._trim(ts)

    def count(self, key: str | None = None) -> int:
        now = datetime.now()
        with self._lock:
            self._trim(now)
            if key is None:
                return len(self._entries)
            return sum(1 for _, k in self._entries if k == key)

    def unique_keys(self) -> set[str]:
        now = datetime.now()
        with self._lock:
            self._trim(now)
            return {k for _, k in self._entries}

    def _trim(self, now: datetime) -> None:
        cutoff = now - self.window
        while self._entries and self._entries[0][0] < cutoff:
            self._entries.pop(0)


def is_private_ip(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False
