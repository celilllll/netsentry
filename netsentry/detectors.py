"""Detectors. Each one looks at every packet and raises an alert when it
sees something that matches its rule. Most of them count events in a
sliding time window per source."""

import json
import math
import os
from collections import defaultdict, deque

from scapy.layers.dhcp import BOOTP, DHCP
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether

from netsentry.alerts import Alert, AlertManager


class SlidingWindow:
    """Keeps (time, value) pairs per key for the last `window` seconds."""

    def __init__(self, window):
        self.window = window
        self._data = defaultdict(deque)

    def add(self, key, value, now):
        dq = self._data[key]
        dq.append((now, value))
        while dq and now - dq[0][0] > self.window:
            dq.popleft()

    def count(self, key):
        return len(self._data.get(key, ()))

    def distinct(self, key):
        return {v for _, v in self._data.get(key, ())}

    def reset(self, key):
        self._data.pop(key, None)


class BaseDetector:
    name = "base"

    def __init__(self, cfg, alerts):
        self.cfg = cfg
        self.alerts = alerts

    def process(self, pkt):
        raise NotImplementedError


class ArpSpoofDetector(BaseDetector):
    """ARP spoofing (what bettercap's arp.spoof and ettercap do).

    Flags an IP whose MAC changes, a gateway answering with the wrong MAC,
    and a single MAC sending a burst of ARP replies.
    """
    name = "arp_spoof"

    def __init__(self, cfg, alerts):
        super().__init__(cfg, alerts)
        self.ip_to_mac = {}
        self.gateway_ip = cfg.get("gateway_ip") or None
        self.gateway_mac = (cfg.get("gateway_mac") or "").lower() or None
        self.replies = SlidingWindow(cfg.get("window", 10))
        self.flood_threshold = cfg.get("reply_flood_threshold", 30)

    def process(self, pkt):
        if not pkt.haslayer(ARP):
            return
        arp = pkt[ARP]
        ip, mac = arp.psrc, (arp.hwsrc or "").lower()
        now = float(pkt.time)
        if not ip or ip == "0.0.0.0" or not mac:
            return

        if (self.gateway_ip and self.gateway_mac and ip == self.gateway_ip
                and mac != self.gateway_mac):
            self.alerts.raise_alert(Alert(
                alert_type="arp_spoof", severity="critical",
                title="Gateway ARP spoofing detected",
                description=(f"Gateway {ip} is announcing MAC {mac}, expected "
                             f"{self.gateway_mac}. Someone may be intercepting "
                             "traffic (MITM)."),
                src_ip=ip, src_mac=mac, packet_time=now,
                details={"expected_mac": self.gateway_mac, "seen_mac": mac},
            ))

        old_mac = self.ip_to_mac.get(ip)
        if old_mac and old_mac != mac:
            is_gw = ip == self.gateway_ip
            self.alerts.raise_alert(Alert(
                alert_type="arp_spoof",
                severity="critical" if is_gw else "high",
                title=f"Possible ARP spoofing: {ip} changed MAC",
                description=f"{ip} was {old_mac}, now it shows up as {mac}.",
                src_ip=ip, src_mac=mac, packet_time=now,
                details={"old_mac": old_mac, "new_mac": mac},
            ))
        self.ip_to_mac[ip] = mac

        if arp.op == 2:  # is-at reply
            self.replies.add(mac, ip, now)
            if self.replies.count(mac) >= self.flood_threshold:
                self.alerts.raise_alert(Alert(
                    alert_type="arp_flood", severity="medium",
                    title=f"ARP reply flood from {mac}",
                    description=(f"{mac} sent {self.replies.count(mac)} ARP replies "
                                 f"in {self.replies.window}s."),
                    src_mac=mac, src_ip=ip, packet_time=now,
                    details={"count": self.replies.count(mac)},
                ))
                self.replies.reset(mac)


class PortScanDetector(BaseDetector):
    """SYN scans (nmap -sS) and the odd-flag scans: NULL, FIN and XMAS."""
    name = "port_scan"

    STEALTH_FLAGS = {
        0x000: "NULL scan",
        0x001: "FIN scan",
        0x029: "XMAS scan",  # FIN + PSH + URG
    }

    def __init__(self, cfg, alerts):
        super().__init__(cfg, alerts)
        self.window = SlidingWindow(cfg.get("window", 10))
        self.threshold = cfg.get("port_threshold", 20)

    def process(self, pkt):
        if not (pkt.haslayer(IP) and pkt.haslayer(TCP)):
            return
        ip, tcp = pkt[IP], pkt[TCP]
        now = float(pkt.time)
        flags = int(tcp.flags) & 0x3F

        if flags in self.STEALTH_FLAGS:
            kind = self.STEALTH_FLAGS[flags]
            self.alerts.raise_alert(Alert(
                alert_type="stealth_scan", severity="high",
                title=f"{kind}: {ip.src} -> {ip.dst}",
                description=(f"{ip.src} is probing {ip.dst} with unusual TCP "
                             f"flags ({kind})."),
                src_ip=ip.src, dst_ip=ip.dst, packet_time=now,
                details={"scan_type": kind, "dport": tcp.dport},
            ))
            return

        if flags == 0x02:  # SYN only
            key = (ip.src, ip.dst)
            self.window.add(key, tcp.dport, now)
            ports = self.window.distinct(key)
            if len(ports) >= self.threshold:
                self.alerts.raise_alert(Alert(
                    alert_type="port_scan", severity="high",
                    title=f"Port scan: {ip.src} -> {ip.dst}",
                    description=(f"{ip.src} sent SYN packets to {len(ports)} "
                                 f"different ports on {ip.dst} within "
                                 f"{self.window.window}s."),
                    src_ip=ip.src, dst_ip=ip.dst, packet_time=now,
                    details={"port_count": len(ports),
                             "sample_ports": sorted(ports)[:15]},
                ))
                self.window.reset(key)


class PingSweepDetector(BaseDetector):
    """One source sending echo requests to many different hosts."""
    name = "ping_sweep"

    def __init__(self, cfg, alerts):
        super().__init__(cfg, alerts)
        self.window = SlidingWindow(cfg.get("window", 10))
        self.threshold = cfg.get("host_threshold", 15)

    def process(self, pkt):
        if not (pkt.haslayer(IP) and pkt.haslayer(ICMP)):
            return
        if pkt[ICMP].type != 8:  # echo request
            return
        ip = pkt[IP]
        now = float(pkt.time)
        self.window.add(ip.src, ip.dst, now)
        hosts = self.window.distinct(ip.src)
        if len(hosts) >= self.threshold:
            self.alerts.raise_alert(Alert(
                alert_type="ping_sweep", severity="medium",
                title=f"Ping sweep from {ip.src}",
                description=(f"{ip.src} pinged {len(hosts)} different hosts "
                             f"within {self.window.window}s."),
                src_ip=ip.src, packet_time=now,
                details={"host_count": len(hosts),
                         "sample_hosts": sorted(hosts)[:15]},
            ))
            self.window.reset(ip.src)


class BruteForceDetector(BaseDetector):
    """Lots of new connections from one source to a login service
    (SSH, RDP, FTP, ...). Each new connection starts with a SYN."""
    name = "brute_force"

    def __init__(self, cfg, alerts):
        super().__init__(cfg, alerts)
        self.ports = set(cfg.get("ports", []))
        self.window = SlidingWindow(cfg.get("window", 30))
        self.threshold = cfg.get("attempt_threshold", 15)

    def process(self, pkt):
        if not (pkt.haslayer(IP) and pkt.haslayer(TCP)):
            return
        tcp = pkt[TCP]
        if (int(tcp.flags) & 0x12) != 0x02 or tcp.dport not in self.ports:
            return
        ip = pkt[IP]
        now = float(pkt.time)
        key = (ip.src, ip.dst, tcp.dport)
        self.window.add(key, tcp.sport, now)
        n = self.window.count(key)
        if n >= self.threshold:
            self.alerts.raise_alert(Alert(
                alert_type="brute_force", severity="high",
                title=f"Possible brute force: {ip.src} -> {ip.dst}:{tcp.dport}",
                description=(f"{ip.src} made {n} connection attempts to "
                             f"{ip.dst}:{tcp.dport} within {self.window.window}s."),
                src_ip=ip.src, dst_ip=ip.dst, packet_time=now,
                details={"port": tcp.dport, "attempts": n},
            ))
            self.window.reset(key)


def shannon_entropy(s):
    if not s:
        return 0.0
    freq = {c: s.count(c) for c in set(s)}
    return -sum((n / len(s)) * math.log2(n / len(s)) for n in freq.values())


class DnsAnomalyDetector(BaseDetector):
    """Long or random-looking DNS names (tunneling), blocklisted domains
    and hosts sending too many queries."""
    name = "dns_anomaly"

    def __init__(self, cfg, alerts):
        super().__init__(cfg, alerts)
        self.max_label = cfg.get("max_label_length", 50)
        self.max_qname = cfg.get("max_qname_length", 100)
        self.entropy_th = cfg.get("entropy_threshold", 4.0)
        self.rate = SlidingWindow(cfg.get("window", 10))
        self.rate_th = cfg.get("query_rate_threshold", 100)
        self.blocklist = [d.lower().strip(".") for d in cfg.get("blocklist", [])]

    def process(self, pkt):
        if not (pkt.haslayer(DNS) and pkt.haslayer(DNSQR) and pkt.haslayer(IP)):
            return
        if pkt[DNS].qr != 0:  # queries only
            return
        src = pkt[IP].src
        now = float(pkt.time)
        qname = pkt[DNSQR].qname
        if isinstance(qname, bytes):
            qname = qname.decode(errors="ignore")
        qname = qname.lower().strip(".")
        labels = qname.split(".")

        for bad in self.blocklist:
            if qname == bad or qname.endswith("." + bad):
                self.alerts.raise_alert(Alert(
                    alert_type="dns_blocklist", severity="high",
                    title=f"Query to blocklisted domain: {qname}",
                    description=f"{src} looked up {bad}, which is on the blocklist.",
                    src_ip=src, packet_time=now, details={"qname": qname},
                ))
                break

        longest = max(labels, key=len) if labels else ""
        sub = ".".join(labels[:-2]) if len(labels) > 2 else ""
        ent = shannon_entropy(sub.replace(".", ""))
        reasons = []
        if len(longest) > self.max_label:
            reasons.append(f"label too long ({len(longest)} chars)")
        if len(qname) > self.max_qname:
            reasons.append(f"name too long ({len(qname)} chars)")
        if len(sub) >= 20 and ent >= self.entropy_th:
            reasons.append(f"high entropy ({ent:.2f})")
        if reasons:
            base = ".".join(labels[-2:])
            self.alerts.raise_alert(Alert(
                alert_type="dns_tunneling", severity="medium",
                title=f"Possible DNS tunneling: {src} -> *.{base}",
                description=f"Suspicious DNS query: {', '.join(reasons)}.",
                src_ip=src, dst_ip=pkt[IP].dst, packet_time=now,
                details={"qname": qname[:200], "entropy": round(ent, 2),
                         "base_domain": base},
            ))

        self.rate.add(src, qname, now)
        if self.rate.count(src) >= self.rate_th:
            self.alerts.raise_alert(Alert(
                alert_type="dns_flood", severity="medium",
                title=f"DNS query flood from {src}",
                description=(f"{src} sent {self.rate.count(src)} DNS queries "
                             f"within {self.rate.window}s."),
                src_ip=src, packet_time=now,
                details={"count": self.rate.count(src)},
            ))
            self.rate.reset(src)


class RogueDhcpDetector(BaseDetector):
    """DHCP replies coming from a server that is not on the allowed list.
    If the list is empty, the first server seen is trusted."""
    name = "rogue_dhcp"

    def __init__(self, cfg, alerts):
        super().__init__(cfg, alerts)
        self.allowed = set(cfg.get("allowed_servers", []))
        self.learn_first = not self.allowed

    def process(self, pkt):
        if not (pkt.haslayer(DHCP) and pkt.haslayer(BOOTP) and pkt.haslayer(IP)):
            return
        if pkt[BOOTP].op != 2:  # server replies only
            return
        server = pkt[IP].src
        for opt in pkt[DHCP].options:
            if isinstance(opt, tuple) and opt[0] == "server_id":
                server = opt[1]
        now = float(pkt.time)

        if self.learn_first and not self.allowed:
            self.allowed.add(server)
            return
        if server not in self.allowed:
            mac = pkt[Ether].src if pkt.haslayer(Ether) else None
            self.alerts.raise_alert(Alert(
                alert_type="rogue_dhcp", severity="critical",
                title=f"Rogue DHCP server: {server}",
                description=(f"Unauthorized DHCP server {server} is handing out "
                             f"leases. Allowed: {', '.join(sorted(self.allowed))}."),
                src_ip=server, src_mac=mac, packet_time=now,
                details={"allowed_servers": sorted(self.allowed)},
            ))


class NewDeviceDetector(BaseDetector):
    """Alerts on a MAC address that has not been seen before. Known devices
    are stored in a JSON file so they survive restarts."""
    name = "new_device"

    def __init__(self, cfg, alerts):
        super().__init__(cfg, alerts)
        self.path = cfg.get("known_devices_file", "logs/known_devices.json")
        self.learning = cfg.get("learning_period", 60)
        self.known = {}
        self.start = None
        self._dirty = 0
        if os.path.exists(self.path):
            try:
                with open(self.path, encoding="utf-8") as f:
                    self.known = json.load(f)
            except (OSError, json.JSONDecodeError):
                self.known = {}

    def save(self):
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        with open(self.path, "w", encoding="utf-8") as f:
            json.dump(self.known, f, indent=2)

    def process(self, pkt):
        if not pkt.haslayer(ARP):
            return
        mac, ip = pkt[ARP].hwsrc.lower(), pkt[ARP].psrc
        if not mac or mac in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
            return
        now = float(pkt.time)
        if self.start is None:
            self.start = now
        if mac in self.known:
            self.known[mac]["last_ip"] = ip
            return

        self.known[mac] = {"first_ip": ip, "last_ip": ip, "first_seen": now}
        self._dirty += 1
        if self._dirty >= 5:
            self.save()
            self._dirty = 0

        if now - self.start < self.learning:
            return
        self.alerts.raise_alert(Alert(
            alert_type="new_device", severity="info",
            title=f"New device: {ip} ({mac})",
            description=f"Previously unseen device: IP {ip}, MAC {mac}.",
            src_ip=ip, src_mac=mac, packet_time=now,
        ))


ALL_DETECTORS = [
    ArpSpoofDetector, PortScanDetector, PingSweepDetector, BruteForceDetector,
    DnsAnomalyDetector, RogueDhcpDetector, NewDeviceDetector,
]


def build_detectors(config, alerts):
    result = []
    for cls in ALL_DETECTORS:
        dcfg = config["detectors"].get(cls.name, {})
        if dcfg.get("enabled", True):
            result.append(cls(dcfg, alerts))
    return result
