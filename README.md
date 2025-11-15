Non-AI Heuristic DoS Attack Detection System

🚀 Project Overview

This project implements a simple, yet robust, Denial of Service (DoS) attack detection system built entirely with Python and the Scapy 
library. Designed as a final-year networking and cybersecurity project, it demonstrates proficiency in low-level packet analysis, 
stateful detection, and network security principles without relying on complex Machine Learning models.

The system acts as a passive Network Intrusion Detection System (NIDS), analyzing traffic destined for a designated target IP address in 
real-time.

✨ Key Features (Heuristics)

The system employs a series of heuristic checks executed every second against a rolling window of recent traffic to identify malicious 
patterns:

High Packet Rate Detection (Volumetric DoS):

Logic: Checks if the total number of packets observed within a 5-second window exceeds a fixed maximum threshold (e.g., 1000 packets).

SYN Flood Analysis (Protocol Attack):

Logic: Calculates the ratio of TCP packets that have the SYN flag set but do not have the ACK or RST set. A ratio above 75% indicates a 
classic incomplete handshake attack.

Repeated Source IP Tracking (Single-Source Flood):

Logic: Monitors the packet count from any single source IP address over a 1-second interval. An excessive rate (e.g., > 50 packets/s) 
from one IP suggests a direct DoS attempt.

Abnormal Spike Detection (Burst Attack):

Logic: Compares the current packet rate (PPS) over the recent 5-second window against a long-term (30-second) moving average. If the 
current rate is N times greater than the average, an alert is triggered.

⚙️ How the Code Works

The system is structured into clear modules for maintainability:

Thresholds Class: Stores all adjustable constants (windows, counts, ratios) in one place.

DoSDetectionEngine Class: The state machine. It holds the packet_history (a deque for the rolling window) and contains the 
analyze_and_detect method which runs the four heuristic checks.

packet_callback Function (Traffic Analyzer): This is Scapy's entry point. It extracts timestamp, source_ip, protocol, and flags, and 
feeds the data into the engine's history queue.

Packet Sniffer (main()): Initializes the engine and uses Scapy's sniff() function, applying a Berkeley Packet Filter (BPF) (dst host 
<target_ip>) for efficient traffic selection.

🛠️ Environment Setup & Installation

Prerequisites

Python 3.x

A Linux environment (like Kali Linux or Ubuntu) with sudo privileges for packet sniffing.

Testing tools: hping3 and nping (standard in Kali).

Installation

Install Scapy:

pip install scapy


🧪 Testing and Demonstration (Lab Environment Only!)

WARNING: DO NOT run these commands on a live network. All testing must be performed in a strictly isolated Host-Only Virtual Machine 
environment.

1. Start the Detector

Assuming your network interface is eth0 and your target/victim IP is 192.168.56.101:

sudo python3 dos_detector.py -i eth0 -t 192.168.56.101


2. Run Test Attacks (From a separate terminal on the same VM)

Attack Type

Command

Detection Triggered

SYN Flood (Protocol)

sudo hping3 -S 192.168.56.101 -p 80 --flood

SYN Flood Alert

UDP Flood (Volumetric)

sudo nping --udp -p 53 192.168.56.101 --rate 1000

High Rate, Repeated IP, Spike

ICMP Flood (Volumetric)

sudo ping -f 192.168.56.101

High Rate, Repeated IP

🚀 Future Enhancements

Potential improvements for an advanced version of this system include:

DDoS Detection: Implementing source IP entropy analysis (Shannon Entropy) to effectively detect Distributed DoS attacks originating from 
numerous sources.

Dynamic Thresholds: Utilizing baseline traffic statistics to automatically calculate and adjust thresholds instead of relying on 
hardcoded values.

Persistence: Logging alerts to a file or database (e.g., Elasticsearch or a local SQLite database) instead of only to the console.


