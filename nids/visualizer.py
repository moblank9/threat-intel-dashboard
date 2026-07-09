import io
import os
from collections import Counter
from datetime import datetime

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.dates as mdates

from nids.utils import logger

PLOT_DIR = os.path.join(os.path.dirname(__file__), "static")


class Visualizer:
    def __init__(self):
        os.makedirs(PLOT_DIR, exist_ok=True)

    def plot_alert_timeline(self, alerts: list, save: bool = True) -> bytes | str:
        if not alerts:
            return b""

        times = [a.timestamp for a in alerts]
        types = [a.alert_type for a in alerts]
        severity_map = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
        sev = [severity_map.get(a.severity, 1) for a in alerts]

        fig, ax = plt.subplots(figsize=(10, 4))
        scatter = ax.scatter(times, sev, c=sev, cmap="Reds", s=40, alpha=0.7)
        ax.set_yticks([1, 2, 3, 4])
        ax.set_yticklabels(["LOW", "MEDIUM", "HIGH", "CRITICAL"])
        ax.set_xlabel("Time")
        ax.set_ylabel("Severity")
        ax.set_title("NIDS — Alert Timeline")
        fig.autofmt_xdate()

        return self._output(fig, "alert_timeline.png" if save else None)

    def plot_alert_pie(self, alerts: list, save: bool = True) -> bytes | str:
        if not alerts:
            return b""

        counter = Counter(a.alert_type for a in alerts)
        labels = list(counter.keys())
        sizes = list(counter.values())
        colors = plt.cm.Set3(range(len(labels)))

        fig, ax = plt.subplots(figsize=(6, 6))
        ax.pie(sizes, labels=labels, autopct="%1.1f%%", colors=colors,
               startangle=90)
        ax.set_title("NIDS — Alert Distribution")

        return self._output(fig, "alert_pie.png" if save else None)

    def plot_bandwidth_history(self, history: list[tuple[datetime, float]],
                               save: bool = True) -> bytes | str:
        if not history:
            return b""

        times, bps_values = zip(*history)

        fig, ax = plt.subplots(figsize=(10, 3))
        ax.plot(times, [b / 1_048_576 for b in bps_values],
                color="tab:blue", linewidth=1)
        ax.set_xlabel("Time")
        ax.set_ylabel("Mbps")
        ax.set_title("NIDS — Bandwidth Usage")
        fig.autofmt_xdate()

        return self._output(fig, "bandwidth.png" if save else None)

    def plot_top_alert_sources(self, alerts: list,
                               save: bool = True) -> bytes | str:
        if not alerts:
            return b""

        counter = Counter(a.src_ip for a in alerts if a.src_ip != "N/A")
        if not counter:
            return b""
        top = counter.most_common(10)
        ips, counts = zip(*top)

        fig, ax = plt.subplots(figsize=(8, 4))
        ax.barh(ips, counts, color="tab:orange")
        ax.set_xlabel("Alert count")
        ax.set_title("NIDS — Top Alert Sources")

        return self._output(fig, "top_sources.png" if save else None)

    def _output(self, fig, filename: str | None) -> bytes | str:
        if filename:
            path = os.path.join(PLOT_DIR, filename)
            fig.savefig(path, dpi=100, bbox_inches="tight")
            plt.close(fig)
            logger.debug("Saved plot: %s", path)
            return path
        buf = io.BytesIO()
        fig.savefig(buf, format="png", dpi=100, bbox_inches="tight")
        plt.close(fig)
        buf.seek(0)
        return buf.read()
