"""Alert object, log file output and the n8n webhook sender."""

import json
import logging
import os
import queue
import socket
import threading
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

import requests

log = logging.getLogger("netsentry")

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

COLORS = {
    "info": "\033[36m",
    "low": "\033[32m",
    "medium": "\033[33m",
    "high": "\033[31m",
    "critical": "\033[1;41m",
}
RESET = "\033[0m"


@dataclass
class Alert:
    alert_type: str
    severity: str
    title: str
    description: str
    src_ip: str | None = None
    src_mac: str | None = None
    dst_ip: str | None = None
    details: dict = field(default_factory=dict)
    # time of the packet (can be old when reading a pcap)
    packet_time: float = field(default_factory=time.time)
    timestamp: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    sensor: str = field(default_factory=socket.gethostname)

    def dedup_key(self):
        return f"{self.alert_type}|{self.src_ip}|{self.src_mac}|{self.dst_ip}"

    def to_dict(self):
        d = asdict(self)
        d["tool"] = "netsentry"
        return d


class N8nNotifier:
    """Posts alerts to an n8n webhook from a background thread, so sniffing
    never waits on the network."""

    def __init__(self, cfg):
        self.url = cfg["webhook_url"]
        self.timeout = cfg.get("timeout", 5)
        self.retries = cfg.get("retries", 3)
        self.min_level = SEVERITY_ORDER.get(cfg.get("min_severity", "low"), 1)
        self.headers = {"Content-Type": "application/json"}
        if cfg.get("auth_token"):
            self.headers[cfg.get("auth_header", "X-NetSentry-Token")] = cfg["auth_token"]

        self._queue = queue.Queue(maxsize=1000)
        self._thread = threading.Thread(target=self._worker, daemon=True)
        self._thread.start()

    def submit(self, alert):
        if SEVERITY_ORDER.get(alert.severity, 0) < self.min_level:
            return
        try:
            self._queue.put_nowait(alert.to_dict())
        except queue.Full:
            log.warning("n8n queue is full, dropping alert")

    def send_now(self, payload):
        for attempt in range(1, self.retries + 1):
            try:
                r = requests.post(self.url, json=payload, headers=self.headers,
                                  timeout=self.timeout)
                if r.status_code < 300:
                    return True
                log.warning("n8n returned %s (attempt %d/%d)", r.status_code,
                            attempt, self.retries)
            except requests.RequestException as e:
                log.warning("could not reach n8n: %s (attempt %d/%d)", e,
                            attempt, self.retries)
            time.sleep(min(2 ** attempt, 10))
        return False

    def _worker(self):
        while True:
            payload = self._queue.get()
            if payload is None:
                break
            self.send_now(payload)
            self._queue.task_done()

    def flush(self, timeout=10):
        end = time.time() + timeout
        while not self._queue.empty() and time.time() < end:
            time.sleep(0.1)


class AlertManager:
    def __init__(self, config):
        self.cooldown = config.get("alert_cooldown", 60)
        self._last_seen = {}
        self.console = config["logging"].get("console", True)
        self.stats = {}

        self.log_path = config["logging"].get("file")
        if self.log_path:
            os.makedirs(os.path.dirname(self.log_path) or ".", exist_ok=True)

        self.notifier = N8nNotifier(config["n8n"]) if config["n8n"].get("enabled") else None

    def raise_alert(self, alert):
        # skip repeats inside the cooldown window
        key = alert.dedup_key()
        last = self._last_seen.get(key)
        if last is not None and alert.packet_time - last < self.cooldown:
            return
        self._last_seen[key] = alert.packet_time

        self.stats[alert.alert_type] = self.stats.get(alert.alert_type, 0) + 1

        if self.log_path:
            with open(self.log_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(alert.to_dict(), ensure_ascii=False) + "\n")

        if self.console:
            color = COLORS.get(alert.severity, "")
            ts = datetime.fromtimestamp(alert.packet_time).strftime("%H:%M:%S")
            print(f"{color}[{ts}] [{alert.severity.upper():8}] {alert.title}{RESET}")
            print(f"           {alert.description}")

        if self.notifier:
            self.notifier.submit(alert)

    def close(self):
        if self.notifier:
            self.notifier.flush()
