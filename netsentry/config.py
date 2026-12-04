"""Default settings and YAML config loading.

Anything set in config.yaml overrides the defaults below.
"""

import copy
import os

import yaml

DEFAULT_CONFIG = {
    # interface to sniff on (eth0, wlan0, ...). None lets scapy pick one.
    "interface": None,

    "logging": {
        # one JSON object per line
        "file": "logs/netsentry_alerts.jsonl",
        "console": True,
    },

    "n8n": {
        "enabled": False,
        "webhook_url": "http://localhost:5678/webhook/netsentry",
        # optional: header auth on the n8n webhook
        "auth_header": "X-NetSentry-Token",
        "auth_token": "",
        # info < low < medium < high < critical
        "min_severity": "low",
        "timeout": 5,
        "retries": 3,
    },

    # seconds before the same alert can fire again
    "alert_cooldown": 60,

    "detectors": {
        "arp_spoof": {
            "enabled": True,
            # set both to watch the gateway specifically
            "gateway_ip": "",
            "gateway_mac": "",
            # this many ARP replies from one MAC within `window` seconds = flood
            "reply_flood_threshold": 30,
            "window": 10,
        },
        "port_scan": {
            "enabled": True,
            # distinct ports hit by one source within `window` seconds
            "port_threshold": 20,
            "window": 10,
        },
        "ping_sweep": {
            "enabled": True,
            # distinct hosts pinged by one source within `window` seconds
            "host_threshold": 15,
            "window": 10,
        },
        "brute_force": {
            "enabled": True,
            "ports": [21, 22, 23, 25, 110, 143, 445, 3306, 3389, 5432, 5900],
            "attempt_threshold": 15,
            "window": 30,
        },
        "dns_anomaly": {
            "enabled": True,
            "max_label_length": 50,
            "max_qname_length": 100,
            "entropy_threshold": 4.0,
            "query_rate_threshold": 100,
            "window": 10,
            "blocklist": [],
        },
        "rogue_dhcp": {
            "enabled": True,
            # if empty, the first DHCP server seen is treated as the real one
            "allowed_servers": [],
        },
        "new_device": {
            "enabled": True,
            "known_devices_file": "logs/known_devices.json",
            # seconds at startup spent just learning devices, no alerts
            "learning_period": 60,
        },
    },
}


def _deep_merge(base, override):
    result = copy.deepcopy(base)
    for key, value in (override or {}).items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = value
    return result


def load_config(path):
    if not path:
        return copy.deepcopy(DEFAULT_CONFIG)
    if not os.path.exists(path):
        raise FileNotFoundError(f"config file not found: {path}")
    with open(path, "r", encoding="utf-8") as f:
        user_cfg = yaml.safe_load(f) or {}
    return _deep_merge(DEFAULT_CONFIG, user_cfg)
