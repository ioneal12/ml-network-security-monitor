# ML Network Security Monitor

A real-time network traffic anomaly detection system built with Python, Scapy, and Isolation Forest.  

This tool captures live or replayed network packets, extracts features, scores them using unsupervised machine learning, and displays anomalies in a real-time Flask + SocketIO dashboard.

---

## Why I Built This

Traditional signature-based intrusion detection systems struggle with unknown threats.  
This project explores unsupervised anomaly detection as a lightweight alternative for identifying suspicious network behavior.

---

## Core Features

- Live packet capture (Scapy)
- PCAP replay mode
-  Isolation Forest anomaly detection
-  Real-time web dashboard (Flask + SocketIO)
- Automatic alert logging
- PCAP export of anomalous packets
- Optional email / Slack alerts
- Optional IP blocking via iptables (Linux)

---

## How It Works

1. Capture packets (live or from PCAP)
2. Extract key features:
   - Source IP
   - Destination IP
   - Protocol
   - Source/Destination Ports
   - Packet Length
3. Train Isolation Forest model during warmup phase
4. Score incoming packets for anomaly detection
5. Emit alerts in real-time dashboard
6. Log and optionally block suspicious IPs

---

## Installation

Clone the repo:

```bash
git clone https://github.com/ioneal12/ml-network-security-monitor.git
cd ml-network-security-monitor
