"""Command line entry point.

  sudo python3 -m netsentry -i eth0
  sudo python3 -m netsentry -i eth0 -c config.yaml
  python3 -m netsentry --pcap capture.pcap
  python3 -m netsentry -c config.yaml --test-webhook
"""

import argparse
import logging
import os
import signal
import sys
import time

from netsentry import __version__
from netsentry.alerts import Alert, AlertManager, N8nNotifier
from netsentry.config import load_config

BANNER = r"""
  _   _      _   ____             _
 | \ | | ___| |_/ ___|  ___ _ __ | |_ _ __ _   _
 |  \| |/ _ \ __\___ \ / _ \ '_ \| __| '__| | | |
 | |\  |  __/ |_ ___) |  __/ | | | |_| |  | |_| |
 |_| \_|\___|\__|____/ \___|_| |_|\__|_|   \__, |
        network monitor v{v}               |___/
"""

# only capture what the detectors use
BPF_FILTER = "arp or icmp or tcp or udp port 53 or udp port 67 or udp port 68"


def parse_args(argv=None):
    p = argparse.ArgumentParser(
        prog="netsentry",
        description="Detects suspicious network activity and reports it to n8n",
    )
    p.add_argument("-i", "--interface", help="interface to sniff on (eth0, wlan0, ...)")
    p.add_argument("-c", "--config", help="YAML config file")
    p.add_argument("--pcap", help="analyze a .pcap file instead of sniffing live")
    p.add_argument("--webhook", help="n8n webhook URL (also turns n8n on)")
    p.add_argument("--log", help="path of the alert log file")
    p.add_argument("--test-webhook", action="store_true",
                   help="send a test alert to n8n and exit")
    p.add_argument("--list-interfaces", action="store_true",
                   help="print available interfaces and exit")
    p.add_argument("-q", "--quiet", action="store_true", help="no banner")
    p.add_argument("-v", "--verbose", action="store_true", help="debug logging")
    p.add_argument("--version", action="version", version=f"netsentry {__version__}")
    return p.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )
    log = logging.getLogger("netsentry")
    logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

    if args.list_interfaces:
        from scapy.all import get_if_list
        for name in get_if_list():
            print(name)
        return

    try:
        config = load_config(args.config)
    except (FileNotFoundError, ValueError) as e:
        sys.exit(f"error: {e}")

    # command line options win over the config file
    if args.interface:
        config["interface"] = args.interface
    if args.webhook:
        config["n8n"]["enabled"] = True
        config["n8n"]["webhook_url"] = args.webhook
    if args.log:
        config["logging"]["file"] = args.log

    if args.test_webhook:
        notifier = N8nNotifier(config["n8n"])
        alert = Alert(alert_type="test", severity="high",
                      title="NetSentry test alert",
                      description="Test message to check the n8n connection.")
        ok = notifier.send_now(alert.to_dict())
        print("n8n accepted the test alert." if ok
              else f"could not deliver to {config['n8n']['webhook_url']}")
        sys.exit(0 if ok else 1)

    if not args.quiet:
        print(BANNER.format(v=__version__))

    if not args.pcap and hasattr(os, "geteuid") and os.geteuid() != 0:
        sys.exit("error: live capture needs root, run it with sudo")

    from scapy.all import sniff  # slow import, so it happens late

    from netsentry.detectors import NewDeviceDetector, build_detectors

    alerts = AlertManager(config)
    detectors = build_detectors(config, alerts)
    log.info("detectors: %s", ", ".join(d.name for d in detectors))
    if config["n8n"].get("enabled"):
        log.info("n8n webhook: %s", config["n8n"]["webhook_url"])
    log.info("alert log: %s", config["logging"].get("file"))

    counter = {"packets": 0}

    def handle(pkt):
        counter["packets"] += 1
        for det in detectors:
            try:
                det.process(pkt)
            except Exception as e:  # one broken detector shouldn't stop the rest
                log.debug("%s failed: %s", det.name, e)

    def shutdown(*_):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, shutdown)

    started = time.time()
    try:
        if args.pcap:
            log.info("reading %s", args.pcap)
            sniff(offline=args.pcap, prn=handle, store=False)
        else:
            log.info("sniffing on %s (Ctrl+C to stop)",
                     config.get("interface") or "default interface")
            sniff(iface=config.get("interface"), prn=handle, store=False,
                  filter=BPF_FILTER)
    except KeyboardInterrupt:
        pass
    except PermissionError:
        sys.exit("error: permission denied, run it with sudo")
    except OSError as e:
        sys.exit(f"error: could not open the interface: {e}")
    finally:
        for det in detectors:
            if isinstance(det, NewDeviceDetector):
                det.save()
        alerts.close()

    elapsed = time.time() - started
    print(f"\n--- summary: {counter['packets']} packets in {elapsed:.1f}s ---")
    if alerts.stats:
        for k, v in sorted(alerts.stats.items(), key=lambda x: -x[1]):
            print(f"  {k:18} {v}")
    else:
        print("  nothing suspicious found")


if __name__ == "__main__":
    main()
