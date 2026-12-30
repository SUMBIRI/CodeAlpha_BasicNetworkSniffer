# CodeAlpha Basic Network Sniffer

A Python and Scapy tool that captures packets and shows source and destination IPs, ports, protocols and payloads.

## Setup (Kali Linux)
    sudo apt update && sudo apt install -y python3-scapy

## Usage
    sudo python3 sniffer.py -c 20
    sudo python3 sniffer.py -i eth0 -f "tcp port 80"
    sudo python3 sniffer.py -c 50 -w capture.pcap

## Test traffic (from a second terminal)
    ping -c 4 8.8.8.8
    curl http://example.com

## Ethics
Capture only on your own machine or a network you have permission to monitor. Do not upload capture files; they can contain private data.
