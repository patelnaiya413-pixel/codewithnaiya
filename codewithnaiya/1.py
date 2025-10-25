#!/usr/bin/env python3
"""
Basic Network Sniffer
- Uses scapy when available for rich parsing.
- Falls back to a raw socket-based sniffer for minimal installs (Linux only).

Usage:
  sudo python3 basic_sniffer.py -i eth0 -c 100 -w capture.pcap

Features:
- Capture packets from an interface
- Print timestamp, src/dst IP, protocol, ports when available, length, and payload preview
- Optionally save captured packets to a pcap file
- Simple statistics (counts by protocol)

Warning: Running a packet sniffer requires root privileges and may be illegal on networks
where you do not have permission to capture traffic. Only run this on networks you own or
have explicit permission to test.
"""

import argparse
import sys
import time
from collections import Counter

try:
    # Prefer scapy for convenience
    from scapy.all import sniff, wrpcap, Raw, IP, IPv6, TCP, UDP, ICMP, Ether
    USE_SCAPY = True
except Exception:
    USE_SCAPY = False


def human_payload_preview(b):
    # show first 48 bytes as ASCII/hex preview
    if not b:
        return ""
    try:
        b = bytes(b)
    except Exception:
        return "<non-bytes>"
    preview = b[:48]
    # ascii-safe
    ascii_part = ''.join((chr(x) if 32 <= x <= 126 else '.') for x in preview)
    hex_part = preview.hex()
    return f"ascii:{ascii_part} hex:{hex_part}"


if USE_SCAPY:
    def packet_summary(pkt):
        ts = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime())
        length = len(pkt)
        src = dst = proto = ''
        sport = dport = ''
        payload = b''

        if pkt.haslayer(IP):
            ip = pkt.getlayer(IP)
            src = ip.src
            dst = ip.dst
            proto = ip.proto
        elif pkt.haslayer(IPv6):
            ip6 = pkt.getlayer(IPv6)
            src = ip6.src
            dst = ip6.dst
            proto = ip6.nh
        else:
            # maybe non-IP (ARP, etc.)
            if pkt.haslayer(Ether):
                src = pkt.src
                dst = pkt.dst
                proto = pkt.type

        if pkt.haslayer(TCP):
            l4 = pkt.getlayer(TCP)
            sport = l4.sport
            dport = l4.dport
            payload = bytes(l4.payload) if l4.payload else b''
            proto_name = 'TCP'
        elif pkt.haslayer(UDP):
            l4 = pkt.getlayer(UDP)
            sport = l4.sport
            dport = l4.dport
            payload = bytes(l4.payload) if l4.payload else b''
            proto_name = 'UDP'
        elif pkt.haslayer(ICMP):
            proto_name = 'ICMP'
            payload = bytes(pkt.getlayer(ICMP).payload) if pkt.getlayer(ICMP).payload else b''
        else:
            proto_name = str(proto)
            # try raw
            if pkt.haslayer(Raw):
                payload = bytes(pkt.getlayer(Raw).load)

        preview = human_payload_preview(payload)
        parts = [f"{ts}", f"len={length}", f"{src}->{dst}", f"{proto_name}"]
        if sport:
            parts.append(f"{sport}->{dport}")
        if preview:
            parts.append(preview)
        print(' | '.join(parts))

    def run_sniffer(interface, count, pcap_out, promisc):
        captured = []
        proto_counter = Counter()

        def cb(pkt):
            captured.append(pkt)
            # update counters
            if pkt.haslayer(TCP):
                proto_counter['TCP'] += 1
            elif pkt.haslayer(UDP):
                proto_counter['UDP'] += 1
            elif pkt.haslayer(ICMP):
                proto_counter['ICMP'] += 1
            else:
                proto_counter['OTHER'] += 1
            packet_summary(pkt)

        sniff(iface=interface, prn=cb, count=count if count>0 else 0, store=False, promisc=promisc)

        if pcap_out and captured:
            try:
                wrpcap(pcap_out, captured)
                print(f"Saved {len(captured)} packets to {pcap_out}")
            except Exception as e:
                print("Failed to write pcap:", e)

        print("\nSummary:")
        for k, v in proto_counter.most_common():
            print(f"  {k}: {v}")


else:
    # Minimal raw socket sniffer (Linux only) without scapy
    import socket

    def parse_ethernet_header(data):
        dst = ':'.join('%02x' % b for b in data[0:6])
        src = ':'.join('%02x' % b for b in data[6:12])
        proto = int.from_bytes(data[12:14], 'big')
        return dst, src, proto

    def parse_ip_header(data):
        version_ihl = data[0]
        version = version_ihl >> 4
        ihl = (version_ihl & 0xF) * 4
        ttl = data[8]
        proto = data[9]
        src = '.'.join(map(str, data[12:16]))
        dst = '.'.join(map(str, data[16:20]))
        return version, ihl, ttl, proto, src, dst

    def raw_packet_summary(pkt):
        ts = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime())
        eth = pkt[0:14]
        dst_mac, src_mac, eth_proto = parse_ethernet_header(eth)
        if eth_proto == 0x0800 and len(pkt) >= 34:  # IPv4
            version, ihl, ttl, proto, src_ip, dst_ip = parse_ip_header(pkt[14:34])
            proto_name = {6: 'TCP', 17: 'UDP', 1: 'ICMP'}.get(proto, str(proto))
            payload = pkt[14+ihl:]
            preview = human_payload_preview(payload)
            print(f"{ts} | {src_ip}->{dst_ip} | {proto_name} | len={len(pkt)} | {preview}")
        else:
            print(f"{ts} | non-IP ethertype=0x{eth_proto:04x} | len={len(pkt)}")

    def run_sniffer(interface, count, pcap_out, promisc):
        proto_counter = Counter()
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
        s.bind((interface, 0))
        saved = []
        try:
            i = 0
            while True:
                raw_data, addr = s.recvfrom(65535)
                raw_packet_summary(raw_data)
                # lightweight counting
                if len(raw_data) >= 34 and raw_data[12:14] == b'\x08\x00':
                    proto = raw_data[23]
                    proto_counter[{6:'TCP',17:'UDP',1:'ICMP'}.get(proto, proto)] += 1
                else:
                    proto_counter['OTHER'] += 1
                if pcap_out:
                    saved.append(raw_data)
                i += 1
                if count>0 and i>=count:
                    break
        except KeyboardInterrupt:
            print('\nInterrupted by user')
        finally:
            if pcap_out and saved:
                try:
                    # write a very simple pcap (pcap file format) - use scapy's wrpcap if available
                    if USE_SCAPY:
                        wrpcap(pcap_out, saved)
                    else:
                        print('PCAP saving without scapy is not implemented in fallback mode.')
                except Exception as e:
                    print('Failed to save pcap:', e)

        print('\nSummary:')
        for k, v in proto_counter.most_common():
            print(f"  {k}: {v}")


def main():
    parser = argparse.ArgumentParser(description='Basic network sniffer (scapy preferred).')
    parser.add_argument('-i', '--interface', required=True, help='Interface to listen on (e.g., eth0)')
    parser.add_argument('-c', '--count', type=int, default=0, help='Number of packets to capture (0=forever)')
    parser.add_argument('-w', '--write', help='Write captured packets to a pcap file')
    parser.add_argument('-p', '--promisc', action='store_true', help='Enable promiscuous mode')
    args = parser.parse_args()

    if not USE_SCAPY:
        print('WARNING: scapy not found - running raw socket fallback. Some features disabled.')

    try:
        run_sniffer(args.interface, args.count, args.write, args.promisc)
    except PermissionError:
        print('Permission denied: you must run this script as root (sudo) to capture packets.')
    except Exception as e:
        print('Error running sniffer:', e)


if __name__ == '__main__':
    main()
