import threading
from datetime import datetime

from scapy.all import sniff, conf

from nids.utils import logger

conf.verb = 0


class PacketSniffer:
    def __init__(self, callback, iface: str | None = None,
                 count: int = 0, store: bool = False,
                 filter_expr: str = ""):
        self._callback = callback
        self._iface = iface
        self._count = count
        self._store = store
        self._filter = filter_expr
        self._thread: threading.Thread | None = None
        self._stop_sniffing = False

    def start(self) -> None:
        self._stop_sniffing = False
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        logger.info(
            "Sniffer started on %s (filter=%s)",
            self._iface or "all interfaces",
            self._filter or "none",
        )

    def stop(self) -> None:
        self._stop_sniffing = True
        logger.info("Sniffer stop requested")

    def is_alive(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def _run(self) -> None:
        sniff(
            iface=self._iface,
            prn=self._handle_packet,
            store=self._store,
            count=self._count or 0,
            filter=self._filter or None,
            stop_filter=lambda _: self._stop_sniffing,
        )

    def _handle_packet(self, packet) -> None:
        try:
            self._callback(packet)
        except Exception:
            logger.exception("Error processing packet")
