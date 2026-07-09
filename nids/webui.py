import threading
from datetime import datetime

from flask import Flask, jsonify, render_template_string, send_file

from nids.utils import logger

INDEX_HTML = """\
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>NIDS Dashboard</title>
<style>
  * { margin: 0; padding: 0; box-sizing: border-box; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
         background: #0f172a; color: #e2e8f0; padding: 24px; }
  h1 { font-size: 1.8em; margin-bottom: 8px; color: #38bdf8; }
  h2 { font-size: 1.2em; margin: 20px 0 10px; color: #94a3b8; }
  .status-bar { display: flex; gap: 16px; flex-wrap: wrap; margin: 16px 0; }
  .card { background: #1e293b; border-radius: 8px; padding: 16px; flex: 1; min-width: 140px; }
  .card .num { font-size: 2em; font-weight: 700; }
  .card .label { font-size: 0.8em; color: #94a3b8; }
  .critical { color: #f87171; }
  .high { color: #fb923c; }
  .medium { color: #fbbf24; }
  .low { color: #4ade80; }
  .alerts { width: 100%; border-collapse: collapse; font-size: 0.9em; }
  .alerts th, .alerts td { padding: 8px 12px; text-align: left; border-bottom: 1px solid #334155; }
  .alerts th { color: #94a3b8; font-weight: 600; }
  .alerts tr:hover { background: #1e293b; }
  .imgs { display: flex; flex-wrap: wrap; gap: 16px; margin-top: 20px; }
  .imgs img { max-width: 100%; border-radius: 8px; border: 1px solid #334155; }
  .refresh { display: inline-block; margin-top: 12px; padding: 8px 20px;
             background: #2563eb; color: #fff; border: none; border-radius: 6px;
             cursor: pointer; font-size: 0.9em; }
  .refresh:hover { background: #1d4ed8; }
  .footer { margin-top: 24px; font-size: 0.75em; color: #475569; text-align: center; }
</style>
</head>
<body>
<h1>NIDS Dashboard</h1>
<p style="color:#94a3b8;">Network Intrusion Detection System — {{ status }}</p>
<div class="status-bar">
  <div class="card"><div class="num critical">{{ stats.critical }}</div><div class="label">Critical</div></div>
  <div class="card"><div class="num high">{{ stats.high }}</div><div class="label">High</div></div>
  <div class="card"><div class="num medium">{{ stats.medium }}</div><div class="label">Medium</div></div>
  <div class="card"><div class="num low">{{ stats.low }}</div><div class="label">Low</div></div>
  <div class="card"><div class="num">{{ stats.total }}</div><div class="label">Total Alerts</div></div>
</div>
<button class="refresh" onclick="location.reload()">Refresh</button>
<h2>Recent Alerts</h2>
<table class="alerts">
<tr><th>Time</th><th>Type</th><th>Severity</th><th>Source</th><th>Destination</th><th>Detail</th></tr>
{% for a in alerts %}
<tr>
  <td>{{ a.timestamp.split('.')[0] }}</td>
  <td>{{ a.type }}</td>
  <td class="{{ a.severity|lower }}">{{ a.severity }}</td>
  <td>{{ a.src_ip }}</td>
  <td>{{ a.dst_ip }}</td>
  <td>{{ a.detail[:80] }}{% if a.detail|length > 80 %}...{% endif %}</td>
</tr>
{% endfor %}
</table>
<h2>Visualizations</h2>
<div class="imgs">
  <img src="/static/alert_timeline.png?{{ cache_bust }}" alt="Alert Timeline">
  <img src="/static/alert_pie.png?{{ cache_bust }}" alt="Alert Distribution">
  <img src="/static/bandwidth.png?{{ cache_bust }}" alt="Bandwidth">
  <img src="/static/top_sources.png?{{ cache_bust }}" alt="Top Sources">
</div>
<div class="footer">NIDS v1.0.0 &mdash; For authorized environments only</div>
<script>setTimeout(function(){ location.reload(); }, 10000);</script>
</body>
</html>
"""


class WebUI:
    def __init__(self, alert_store: list, bandwidth_history: list,
                 visualizer, host: str = "127.0.0.1", port: int = 5000):
        self._alert_store = alert_store
        self._bandwidth_history = bandwidth_history
        self._viz = visualizer
        self._host = host
        self._port = port
        self._running = False
        self._app = Flask(__name__)
        self._thread: threading.Thread | None = None
        self._register_routes()

    def _register_routes(self) -> None:
        app = self._app

        @app.route("/")
        def dashboard():
            status = "Running" if self._running else "Standby"
            alerts = list(self._alert_store)
            sev = {"critical": 0, "high": 0, "medium": 0, "low": 0}
            for a in alerts:
                s = a.severity.lower()
                if s in sev:
                    sev[s] += 1
            sev["total"] = len(alerts)
            return render_template_string(
                INDEX_HTML,
                status=status,
                stats=sev,
                alerts=[a.to_dict() for a in alerts[-50:]],
                cache_bust=datetime.now().timestamp(),
            )

        @app.route("/api/alerts")
        def api_alerts():
            return jsonify([a.to_dict() for a in self._alert_store[-200:]])

        @app.route("/api/stats")
        def api_stats():
            alerts = self._alert_store
            return jsonify({
                "total": len(alerts),
                "types": list({a.alert_type for a in alerts}),
                "running": self._running,
            })

    def start(self) -> None:
        self._running = True
        self._thread = threading.Thread(
            target=lambda: self._app.run(
                host=self._host, port=self._port, debug=False,
                use_reloader=False, threaded=True,
            ),
            daemon=True,
        )
        self._thread.start()
        logger.info("Web UI listening on http://%s:%d", self._host, self._port)

    def stop(self) -> None:
        self._running = False
        logger.info("Web UI stopping")
