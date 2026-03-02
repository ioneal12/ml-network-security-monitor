"""
ML Network Security Monitor
----------------------------
Features:
- PCAP replay & live capture
- ML anomaly detection (IsolationForest)
- Console + log alerts
- Flask + SocketIO dashboard (localhost)
"""

import argparse
import json
import threading
import time
from dataclasses import dataclass, asdict
from typing import Optional

from flask import Flask, render_template_string
from flask_socketio import SocketIO

from sklearn.ensemble import IsolationForest
import numpy as np

from scapy.all import sniff, rdpcap, IP, IPv6, TCP, UDP, Packet, wrpcap
import requests
import os

# ---------------- Configuration ----------------

WARMUP_PACKETS = 200
REFIT_EVERY = 1000
ALERT_THRESHOLD = 0.5

ALERT_PCAP = "alerts.pcap"
ALERT_LOG = "alerts.log"

# ---------------- Feature Extraction ----------------

@dataclass
class PacketFeatures:
    src: str
    dst: str
    proto: str
    l4_src: int
    l4_dst: int
    length: int

def extract_features(pkt: Packet) -> PacketFeatures:
    src = pkt[IP].src if IP in pkt else (pkt[IPv6].src if IPv6 in pkt else "0.0.0.0")
    dst = pkt[IP].dst if IP in pkt else (pkt[IPv6].dst if IPv6 in pkt else "0.0.0.0")
    proto = pkt.proto if IP in pkt else (pkt.nh if IPv6 in pkt else 0)
    l4_src = pkt[TCP].sport if TCP in pkt else (pkt[UDP].sport if UDP in pkt else 0)
    l4_dst = pkt[TCP].dport if TCP in pkt else (pkt[UDP].dport if UDP in pkt else 0)
    length = len(pkt)

    return PacketFeatures(src, dst, str(proto), l4_src, l4_dst, length)

# ---------------- ML Model ----------------

class AnomalyModel:
    def __init__(self):
        self.model: Optional[IsolationForest] = None
        self.buffer = []

    def score(self, feats: PacketFeatures):
        x = np.array([[feats.l4_src, feats.l4_dst, feats.length]])

        if self.model is None:
            self.buffer.append(x[0])
            if len(self.buffer) >= WARMUP_PACKETS:
                self.model = IsolationForest(contamination=0.05)
                self.model.fit(np.array(self.buffer))
            return 0.0, False

        score = -self.model.decision_function(x)[0]
        is_anomaly = score > ALERT_THRESHOLD

        self.buffer.append(x[0])
        if len(self.buffer) >= REFIT_EVERY:
            self.model.fit(np.array(self.buffer))
            self.buffer = []

        return score, is_anomaly

model = AnomalyModel()

# ---------------- Logging ----------------

def log_alert(msg: str):
    with open(ALERT_LOG, "a") as f:
        f.write(f"[{time.ctime()}] {msg}\n")

# ---------------- Flask Dashboard ----------------

app = Flask(__name__)
socketio = SocketIO(app)

HTML = """
<!DOCTYPE html>
<html>
<head>
<title>Network Security Monitor</title>
<style>
body { font-family: Arial; background:#f0f0f0; }
#alerts { margin-top:20px; }
.alert { padding:5px; border-bottom:1px solid #ccc; }
</style>
<script src="https://cdn.socket.io/4.7.2/socket.io.min.js"></script>
<script>
var socket = io();
socket.on('alert', function(data) {
    var div = document.createElement('div');
    div.className = 'alert';
    div.innerText = data.msg;
    document.getElementById('alerts').prepend(div);
});
</script>
</head>
<body>
<h2>Network Security Monitor</h2>
<div id="alerts"></div>
</body>
</html>
"""

@app.route("/")
def index():
    return render_template_string(HTML)

# ---------------- Packet Handling ----------------

packet_count = 0

def on_packet(pkt: Packet):
    global packet_count
    packet_count += 1

    feats = extract_features(pkt)
    score, is_anomaly = model.score(feats)

    if is_anomaly and model.model is not None:
        msg = f"Anomalous packet {feats.src}->{feats.dst} ({feats.proto}:{feats.l4_src}->{feats.l4_dst}) score={score:.4f}"
        print("[ALERT]", msg)
        socketio.emit('alert', {'msg': msg})
        wrpcap(ALERT_PCAP, [pkt], append=True)
        log_alert(msg)

# ---------------- Main ----------------

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="ML Network Security Monitor")
    parser.add_argument("--pcap", help="PCAP file to replay")
    parser.add_argument("--iface", help="Network interface for live capture")
    parser.add_argument("--port", type=int, default=5000)
    args = parser.parse_args()

    # Start dashboard
    threading.Thread(
        target=lambda: socketio.run(app, host="127.0.0.1", port=args.port, debug=False, use_reloader=False),
        daemon=True
    ).start()

    print(f"Dashboard running at http://127.0.0.1:{args.port}")

    # PCAP replay
    if args.pcap:
        if not os.path.isfile(args.pcap):
            print(f"Error: File '{args.pcap}' not found.")
            exit(1)

        packets = rdpcap(args.pcap)
        print(f"Loaded {len(packets)} packets from {args.pcap}")

        for pkt in packets:
            on_packet(pkt)

    # Live capture
    elif args.iface:
        print(f"Starting live capture on interface {args.iface}...")
        sniff(iface=args.iface, prn=on_packet)

    else:
        print("Error: Provide either --pcap or --iface")
