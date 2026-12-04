"""Builds a fake traffic capture (tests/test_attacks.pcap) for testing.

It only writes packets to a file and sends nothing on the network. Run:

    python3 tests/make_test_pcap.py
    python3 -m netsentry --pcap tests/test_attacks.pcap -c config.example.yaml
"""

import os
import random

from scapy.all import wrpcap
from scapy.layers.dhcp import BOOTP, DHCP
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether

GW_IP, GW_MAC = "192.168.1.1", "aa:aa:aa:aa:aa:01"
VICTIM_IP, VICTIM_MAC = "192.168.1.10", "aa:aa:aa:aa:aa:10"
ATTACKER_IP, ATTACKER_MAC = "192.168.1.66", "de:ad:be:ef:00:66"

packets = []
t = 1_700_000_000.0


def add(pkt, dt=0.01):
    global t
    t += dt
    pkt.time = t
    packets.append(pkt)


# normal traffic
add(Ether(src=GW_MAC) / ARP(op=2, psrc=GW_IP, hwsrc=GW_MAC, pdst=VICTIM_IP))
add(Ether(src=VICTIM_MAC) / ARP(op=1, psrc=VICTIM_IP, hwsrc=VICTIM_MAC, pdst=GW_IP))
add(Ether() / IP(src=VICTIM_IP, dst="8.8.8.8") / UDP(sport=5353, dport=53)
    / DNS(rd=1, qd=DNSQR(qname="www.google.com")))
add(Ether() / IP(src=VICTIM_IP, dst="93.184.216.34") / TCP(sport=40000, dport=443, flags="S"))

# the real DHCP server answers once (gets trusted)
add(Ether(src=GW_MAC) / IP(src=GW_IP, dst="255.255.255.255") / UDP(sport=67, dport=68)
    / BOOTP(op=2, yiaddr="192.168.1.20")
    / DHCP(options=[("message-type", "offer"), ("server_id", GW_IP), "end"]))

# skip past the new-device learning period
t += 70

# ARP spoofing: attacker claims to be the gateway
for _ in range(35):
    add(Ether(src=ATTACKER_MAC) / ARP(op=2, psrc=GW_IP, hwsrc=ATTACKER_MAC,
                                      pdst=VICTIM_IP), dt=0.1)

# SYN scan
for port in range(1, 101):
    add(Ether() / IP(src=ATTACKER_IP, dst=VICTIM_IP)
        / TCP(sport=random.randint(30000, 60000), dport=port, flags="S"), dt=0.005)

# XMAS scan
add(Ether() / IP(src=ATTACKER_IP, dst=VICTIM_IP) / TCP(dport=80, flags="FPU"))

# ping sweep
for host in range(2, 40):
    add(Ether() / IP(src=ATTACKER_IP, dst=f"192.168.1.{host}") / ICMP(type=8), dt=0.01)

# SSH brute force
for _ in range(25):
    add(Ether() / IP(src="10.0.0.99", dst=VICTIM_IP)
        / TCP(sport=random.randint(30000, 60000), dport=22, flags="S"), dt=0.3)

# DNS tunneling: long random subdomains
alphabet = "abcdefghijklmnopqrstuvwxyz234567"
for _ in range(5):
    chunk = "".join(random.choice(alphabet) for _ in range(60))
    add(Ether() / IP(src=VICTIM_IP, dst="8.8.8.8") / UDP(sport=5353, dport=53)
        / DNS(rd=1, qd=DNSQR(qname=f"{chunk}.data.evil-tunnel.com")))

# blocklisted domain (see config.example.yaml)
add(Ether() / IP(src=VICTIM_IP, dst="8.8.8.8") / UDP(sport=5353, dport=53)
    / DNS(rd=1, qd=DNSQR(qname="login.malware-example.test")))

# rogue DHCP server
add(Ether(src=ATTACKER_MAC) / IP(src=ATTACKER_IP, dst="255.255.255.255")
    / UDP(sport=67, dport=68) / BOOTP(op=2, yiaddr="192.168.1.21")
    / DHCP(options=[("message-type", "offer"), ("server_id", ATTACKER_IP), "end"]))

# new device
add(Ether(src="11:22:33:44:55:66") / ARP(op=1, psrc="192.168.1.77",
                                         hwsrc="11:22:33:44:55:66", pdst=GW_IP))

out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "test_attacks.pcap")
wrpcap(out, packets)
print(f"wrote {len(packets)} packets to {out}")
