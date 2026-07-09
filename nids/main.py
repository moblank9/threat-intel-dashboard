import argparse
import signal
import sys
import threading
import time
from datetime import datetime

from nids import __version__
from nids.detectors import (
    ArpSpoofDetector,
    BandwidthDetector,
    DnsTunnelDetector,
    PortScanDetector,
    SuspiciousProtocolDetector,
    SynFloodDetector,
)
from nids.sniffer import PacketSniffer
from nids.utils import Alert, logger
from nids.visualizer import Visualizer
from nids.webui import WebUI


class NIDS:
    def __init__(self, iface: str | None = None, web_host: str = "127.0.0.1",
                 web_port: int = 5000, no_web: bool = False):
        self._iface = iface
        self._alerts: list[Alert] = []
        self._bandwidth_history: list[tuple[datetime, float]] = []
        self._lock = threading.Lock()
        self._running = False

        self._detectors = [
            PortScanDetector(),
            SynFloodDetector(),
            DnsTunnelDetector(),
            ArpSpoofDetector(),
            SuspiciousProtocolDetector(),
            BandwidthDetector(),
        ]

        self._visualizer = Visualizer()
        self._sniffer = PacketSniffer(callback=self._on_packet, iface=iface)
        self._webui = WebUI(
            alert_store=self._alerts,
            bandwidth_history=self._bandwidth_history,
            visualizer=self._visualizer,
            host=web_host,
            port=web_port,
        ) if not no_web else None

        signal.signal(signal.SIGINT, self._signal_handler)
        signal.signal(signal.SIGTERM, self._signal_handler)

    def _on_packet(self, packet) -> None:
        for detector in self._detectors:
            try:
                alert = detector.analyze(packet)
                if alert:
                    self._record_alert(alert)
            except Exception:
                logger.exception("Detector error")

    def _record_alert(self, alert: Alert) -> None:
        with self._lock:
            self._alerts.append(alert)
            logger.warning("%s", alert)

    def _bandwidth_loop(self) -> None:
        bw_detector = None
        for d in self._detectors:
            if isinstance(d, BandwidthDetector):
                bw_detector = d
                break
        if not bw_detector:
            return

        while self._running:
            alert = bw_detector.analyze()
            if alert:
                self._record_alert(alert)
            with self._lock:
                counters = __import__("psutil").net_io_counters()
                bps = counters.bytes_total
                self._bandwidth_history.append((datetime.now(), bps))
                if len(self._bandwidth_history) > 300:
                    self._bandwidth_history[:] = self._bandwidth_history[-300:]
            time.sleep(2.0)

    def _regenerate_plots(self) -> None:
        while self._running:
            time.sleep(15.0)
            with self._lock:
                alerts = list(self._alerts)
                bw = list(self._bandwidth_history)
            try:
                self._visualizer.plot_alert_timeline(alerts)
                self._visualizer.plot_alert_pie(alerts)
                self._visualizer.plot_bandwidth_history(bw)
                self._visualizer.plot_top_alert_sources(alerts)
            except Exception:
                logger.exception("Plot generation failed")

    def _signal_handler(self, signum, frame) -> None:
        logger.info("Received signal %s, shutting down...", signum)
        self.stop()

    def start(self) -> None:
        self._running = True

        logger.info("NIDS v%s starting", __version__)
        logger.info(
            "DISCLAIMER: Only use on networks you own or have "
            "explicit permission to monitor."
        )

        self._sniffer.start()
        if self._webui:
            self._webui.start()

        bw_thread = threading.Thread(target=self._bandwidth_loop, daemon=True)
        bw_thread.start()

        plot_thread = threading.Thread(target=self._regenerate_plots, daemon=True)
        plot_thread.start()

        try:
            while self._running:
                time.sleep(1.0)
        except KeyboardInterrupt:
            self.stop()

    def stop(self) -> None:
        self._running = False
        self._sniffer.stop()
        if self._webui:
            self._webui.stop()
        logger.info("NIDS stopped. %d total alerts.", len(self._alerts))


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Network Intrusion Detection System",
        epilog="Use only on authorized networks.",
    )
    parser.add_argument(
        "-i", "--iface",
        help="Network interface to sniff (default: all)",
        default=None,
    )
    parser.add_argument(
        "--web-host",
        help="Web UI host (default: 127.0.0.1)",
        default="127.0.0.1",
    )
    parser.add_argument(
        "--web-port",
        help="Web UI port (default: 5000)",
        type=int,
        default=5000,
    )
    parser.add_argument(
        "--no-web",
        help="Disable the web dashboard",
        action="store_true",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    args = parser.parse_args()

    nids = NIDS(
        iface=args.iface,
        web_host=args.web_host,
        web_port=args.web_port,
        no_web=args.no_web,
    )
    nids.start()


if __name__ == "__main__":
    sys.exit(main())
