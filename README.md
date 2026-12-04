# NetSentry

A small network intrusion detector written in Python. It sniffs traffic on a Kali box, flags suspicious activity (ARP spoofing, port scans and so on), writes the alerts to a log file and forwards them to an n8n webhook, so n8n can send them to Telegram or wherever you like.

It is passive. It only listens and never sends packets or blocks anything.

```
network traffic -> NetSentry -> alerts.jsonl
                       |
                       +-> n8n webhook -> Telegram / email / Sheets ...
```

## What it detects

| Detector | What | How |
|---|---|---|
| `arp_spoof` | ARP spoofing / MITM (bettercap, ettercap) | an IP changes MAC, the gateway answers with a wrong MAC, ARP reply bursts |
| `port_scan` | nmap scans (`-sS`, `-sN`, `-sF`, `-sX`) | many SYNs to different ports, or odd TCP flags |
| `ping_sweep` | host discovery (`nmap -sn`) | one source pings many hosts |
| `brute_force` | SSH / RDP / FTP password guessing | many new connections to the same service |
| `dns_anomaly` | DNS tunneling, blocklisted domains | long random-looking names, high entropy, query floods |
| `rogue_dhcp` | fake DHCP server | DHCP reply from a server that is not allowed |
| `new_device` | unknown device on the network | MAC address not seen before |

All thresholds are in `config.example.yaml`.

## Install

Tested on Kali. Anything Debian-based should work.

```bash
git clone https://github.com/celilllll/netsentry.git
cd netsentry
chmod +x install.sh
sudo ./install.sh
```

This puts everything in `/opt/netsentry`, creates a virtualenv, adds a `netsentry` command and installs a systemd service.

If you would rather do it by hand:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp config.example.yaml config.yaml
sudo .venv/bin/python -m netsentry -c config.yaml
```

## Configure

Edit `/opt/netsentry/config.yaml`. The things you will want to change:

```yaml
interface: eth0                    # check with: ip a

n8n:
  enabled: true
  webhook_url: http://localhost:5678/webhook/netsentry

detectors:
  arp_spoof:
    gateway_ip: "192.168.1.1"
    gateway_mac: "aa:bb:cc:dd:ee:ff"
```

To find your router:

```bash
ip route | grep default       # gateway IP
ip neigh show 192.168.1.1     # its MAC (ping it first if this is empty)
```

Leave `gateway_ip` and `gateway_mac` empty if you don't want the gateway check. MAC changes and ARP floods are still detected.

## Run

```bash
sudo netsentry -c /opt/netsentry/config.yaml          # live
sudo netsentry -i wlan0 -c /opt/netsentry/config.yaml # another interface
netsentry --pcap capture.pcap                         # analyze a capture, no root needed
netsentry -c /opt/netsentry/config.yaml --test-webhook

sudo systemctl enable --now netsentry                 # run in the background
sudo journalctl -u netsentry -f
```

Alerts are appended to `logs/netsentry_alerts.jsonl`, one JSON object per line:

```json
{"alert_type": "port_scan", "severity": "high", "title": "Port scan: 192.168.1.69 -> 192.168.1.64",
 "src_ip": "192.168.1.69", "dst_ip": "192.168.1.64", "details": {"port_count": 20}}
```

If Kali runs in a VM, set the network adapter to Bridged, otherwise it only sees its own traffic.

## n8n and Telegram

1. Start n8n (Docker is the easy way):

   ```bash
   sudo apt install -y docker.io
   sudo docker run -d --name n8n --restart unless-stopped -p 5678:5678 \
     -v n8n_data:/home/node/.n8n docker.n8n.io/n8nio/n8n
   ```

   Then open http://localhost:5678 and create an account.

2. Import `n8n/netsentry_workflow.json` (workflow menu, Import from File). The workflow is: Webhook -> Format message -> High or critical? -> Send to Telegram.

3. Create a bot with @BotFather and copy the token. Send the bot any message, then open `https://api.telegram.org/bot<TOKEN>/getUpdates` and read your chat id from `"chat":{"id": ...}`.

4. In the Telegram node, add a credential with the token and put the chat id in the Chat ID field.

5. Publish the workflow, then check it:

   ```bash
   netsentry -c /opt/netsentry/config.yaml --test-webhook
   ```

   A test message should show up in Telegram.

Use the Production URL (`/webhook/...`), not the test one (`/webhook-test/...`), which only works while you are listening for a test event in the editor.

To protect the webhook, set Header Auth on the Webhook node and put the same value in `auth_token` in `config.yaml`.

## Testing without attacking anything

`tests/make_test_pcap.py` writes a fake capture containing most of the attacks above. It does not touch the network.

```bash
python3 tests/make_test_pcap.py
python3 -m netsentry --pcap tests/test_attacks.pcap -c config.example.yaml
```

For a live test, scan one of your own machines:

```bash
nmap -sS 192.168.1.10
```

## Layout

```
netsentry/
  cli.py          argument parsing and the sniff loop
  detectors.py    the detectors
  alerts.py       alert object, log file, n8n sender
  config.py       defaults and YAML loading
n8n/              workflow json and the code used in its Code node
systemd/          service file
tests/            fake traffic generator
```

## Notes

Only monitor networks you own or have permission to monitor. The default thresholds are guesses and may need tuning on a busy network.

## License

MIT
