#!/usr/bin/env python3
"""Basic network sniffer (CodeAlpha Task 1). Run only on networks you may monitor."""
import argparse
from datetime import datetime

from scapy.all import ARP, ICMP, IP, TCP, UDP, IPv6, Raw, sniff, wrpcap


def describe(packet):
    """Return a readable summary of one packet, or None if it is not IP or ARP."""
    time = datetime.fromtimestamp(float(packet.time)).strftime("%H:%M:%S")

    if ARP in packet:
        return f"[{time}] ARP   {packet[ARP].psrc} -> {packet[ARP].pdst}"

    if IP in packet:
        layer = packet[IP]
    elif IPv6 in packet:
        layer = packet[IPv6]
    else:
        return None

    src, dst = layer.src, layer.dst
    if TCP in packet:
        proto = "TCP"
        info = f"{src}:{packet[TCP].sport} -> {dst}:{packet[TCP].dport} flags={packet[TCP].flags}"
    elif UDP in packet:
        proto = "UDP"
        info = f"{src}:{packet[UDP].sport} -> {dst}:{packet[UDP].dport}"
    elif ICMP in packet:
        proto = "ICMP"
        info = f"{src} -> {dst} type={packet[ICMP].type}"
    else:
        proto = "OTHER"
        info = f"{src} -> {dst}"

    line = f"[{time}] {proto:<5} {info} len={len(packet)}"

    if Raw in packet:
        data = bytes(packet[Raw].load[:64])
        # Replace non-printable bytes so binary data cannot disturb the terminal
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in data)
        line += f"\n        payload: {text}"
    return line


def show(packet):
    line = describe(packet)
    if line:
        print(line)


def main():
    parser = argparse.ArgumentParser(description="Basic network sniffer")
    parser.add_argument("-i", "--interface", help="e.g. eth0 or wlan0")
    parser.add_argument("-c", "--count", type=int, default=0, help="packets to capture (0 = until Ctrl+C)")
    parser.add_argument("-f", "--filter", help="BPF filter, e.g. 'tcp port 80'")
    parser.add_argument("-w", "--write", help="save the capture to a .pcap file")
    args = parser.parse_args()

    print("Sniffing... press Ctrl+C to stop.")
    try:
        packets = sniff(iface=args.interface, count=args.count, filter=args.filter,
                        prn=show, store=bool(args.write))
    except PermissionError:
        raise SystemExit("Permission denied: run with sudo.")

    if args.write:
        wrpcap(args.write, packets)
        print(f"Saved {len(packets)} packets to {args.write}")


if __name__ == "__main__":
    main()
