# DPI Engine - Deep Packet Inspection System

<div align="center">

![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux-green)
![Networking](https://img.shields.io/badge/Networking-Deep%20Packet%20Inspection-red)
![Architecture](https://img.shields.io/badge/Architecture-Multi--Threaded-purple)
![Traffic](https://img.shields.io/badge/Traffic-PCAP%20Analysis-yellow)
![TLS](https://img.shields.io/badge/TLS-SNI%20Extraction-blueviolet)
![Status](https://img.shields.io/badge/Status-Functional-success)

</div>

---

# DPI Engine - Deep Packet Inspection System

This document explains everything about this project — from networking basics to the internal packet-processing pipeline and multi-threaded DPI architecture.

The engine processes PCAP traffic, performs deep packet inspection, extracts TLS SNI information, classifies applications, tracks flows, applies filtering rules, and generates traffic reports.

---

# Table of Contents

1. What is DPI?
2. Networking Background
3. Project Overview
4. Repository Structure
5. Packet Processing Pipeline
6. Multi-threaded Architecture
7. Deep Dive Into Core Modules
8. TLS SNI Extraction
9. Flow Tracking
10. Rule Engine and Blocking
11. Installation and Running
12. Traffic Reports
13. Performance Concepts
14. Future Improvements

---

# 1. What is DPI?

Deep Packet Inspection (DPI) is a traffic inspection technique used to analyze packet contents beyond basic IP headers.

Traditional packet filters inspect:

- source IP
- destination IP
- source port
- destination port
- protocol

A DPI engine inspects:

- TLS handshakes
- HTTP requests
- DNS packets
- application signatures
- payload metadata
- encrypted traffic indicators

---

# Real World Uses

- Enterprise traffic filtering
- Security monitoring
- Intrusion detection systems
- ISP traffic shaping
- Malware detection
- Network analytics
- Application visibility
- Traffic engineering

---

# 2. Networking Background

## Network Stack

```text
┌─────────────────────────────────────────────────────────┐
│ Layer 7: Application    │ HTTP, TLS, DNS               │
├─────────────────────────────────────────────────────────┤
│ Layer 4: Transport      │ TCP, UDP                     │
├─────────────────────────────────────────────────────────┤
│ Layer 3: Network        │ IPv4                         │
├─────────────────────────────────────────────────────────┤
│ Layer 2: Data Link      │ Ethernet                     │
└─────────────────────────────────────────────────────────┘
```

---

## Packet Structure

```text
┌──────────────────────────────────────────────────────────────────┐
│ Ethernet Header                                                 │
│ ┌──────────────────────────────────────────────────────────────┐ │
│ │ IPv4 Header                                                  │ │
│ │ ┌──────────────────────────────────────────────────────────┐ │ │
│ │ │ TCP / UDP Header                                         │ │ │
│ │ │ ┌──────────────────────────────────────────────────────┐ │ │ │
│ │ │ │ Payload                                              │ │ │ │
│ │ │ │ TLS / HTTP / DNS Data                                │ │ │ │
│ │ │ └──────────────────────────────────────────────────────┘ │ │ │
│ │ └──────────────────────────────────────────────────────────┘ │ │
│ └──────────────────────────────────────────────────────────────┘ │
└──────────────────────────────────────────────────────────────────┘
```

---

## Five Tuple

Every network flow is identified using:

- Source IP
- Destination IP
- Source Port
- Destination Port
- Protocol

Packets sharing the same five-tuple belong to the same connection.

---

# 3. Project Overview

```text
┌─────────────┐     ┌─────────────┐     ┌─────────────┐
│ PCAP Input  │     │ DPI Engine  │     │ Output      │
│ Capture     │ ──► │             │ ──► │ Filtered    │
│ Traffic     │     │ - Parse     │     │ Traffic     │
└─────────────┘     │ - Inspect   │     └─────────────┘
                    │ - Track     │
                    │ - Block     │
                    │ - Report    │
                    └─────────────┘
```

---

# 4. Repository Structure

```text
packet_analyzer/
├── include/
├── src/
├── generate_test_pcap.py
├── README.md
├── WINDOWS_SETUP.md
├── requirements.txt
└── run.py
```

---

# 5. Packet Processing Pipeline

## Step 1 — Read Packets

```python
reader = PcapReader()
reader.open('capture.pcap')
```

---

## Step 2 — Parse Network Protocols

```python
parsed = PacketParser.parse(raw_packet)
```

---

## Step 3 — Create Flow Entry

```python
flow_key = FiveTuple(src_ip, dst_ip, src_port, dst_port, protocol)
```

---

## Step 4 — Extract TLS SNI / HTTP Host

```python
sni = SNIExtractor.extract(payload)
```

---

## Step 5 — Classify Application

```python
app = sni_to_app_type(sni)
```

---

## Step 6 — Apply Filtering Rules

```python
if rules.is_blocked(src_ip, app, sni):
    drop_packet()
```

---

## Step 7 — Generate Statistics

- packet counts
- dropped packets
- forwarded packets
- active flows
- application breakdown

---

# 6. Multi-threaded Architecture

```text
                    ┌─────────────────┐
                    │  Reader Thread  │
                    └────────┬────────┘
                             │
              ┌──────────────┴──────────────┐
              ▼                             ▼
    ┌─────────────────┐           ┌─────────────────┐
    │ Load Balancer   │           │ Load Balancer   │
    └────────┬────────┘           └────────┬────────┘
             │                             │
      ┌──────┴──────┐               ┌──────┴──────┐
      ▼             ▼               ▼             ▼
┌──────────┐ ┌──────────┐   ┌──────────┐ ┌──────────┐
│Fast Path │ │Fast Path │   │Fast Path │ │Fast Path │
└─────┬────┘ └─────┬────┘   └─────┬────┘ └─────┬────┘
      │            │              │            │
      └────────────┴──────────────┴────────────┘
                          │
                          ▼
                 ┌────────────────┐
                 │ Output Queue   │
                 └────────────────┘
```

---

# 7. Deep Dive Into Core Modules

## pcap_reader.py
- packet capture loading
- PCAP parsing
- packet iteration

## packet_parser.py
- Ethernet parsing
- IPv4 parsing
- TCP parsing
- UDP parsing
- payload extraction

## sni_extractor.py
- TLS Client Hello parsing
- SNI extraction
- HTTP Host extraction

## connection_tracker.py
- flow tracking
- packet counters
- connection state management

## rule_manager.py
- IP blocking
- application blocking
- domain blocking

## fast_path.py
- DPI inspection
- packet classification
- traffic filtering

## dpi_engine.py
- worker orchestration
- queue management
- packet pipeline control

---

# 8. TLS SNI Extraction

```text
TLS Client Hello
├── Version
├── Random
├── Cipher Suites
└── Extensions
    └── SNI Extension
        └── Server Name
```

Example domains:

```text
www.youtube.com
www.facebook.com
github.com
```

---

# 9. Flow Tracking

The engine tracks:

- packets per flow
- bytes per flow
- application types
- connection metadata
- blocking states

---

# 10. Rule Engine and Blocking

Supported filtering:

- IP blocking
- application blocking
- domain blocking

Example:

```bash
python src/main_working.py input.pcap output.pcap --block-domain youtube
```

---

# 11. Installation and Running

## Install Dependencies

```bash
pip install -r requirements.txt
```

## Run DPI Engine

```bash
python src/main_working.py input.pcap output.pcap
```

---

# 12. Traffic Reports

```text
============================================================
                    DPI ENGINE REPORT
============================================================
Total Packets : 120
Forwarded     : 100
Dropped       : 20
```

---

# 13. Performance Concepts

The engine uses:

- consistent hashing
- parallel worker threads
- asynchronous packet processing
- queue-based dispatching
- flow-local packet handling

---

# 14. Future Improvements

- HTTP/3 support
- QUIC parsing
- live packet capture
- machine learning classification
- advanced analytics
