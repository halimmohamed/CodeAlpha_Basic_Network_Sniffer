import os
import sys

try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP
except ImportError:
    print("[!] Scapy library is missing. Install it using: pip install scapy")
    sys.exit(1)

def packet_callback(packet):
    if IP in packet:
        ip_src = packet[IP].src
        ip_dst = packet[IP].dst
        proto = packet[IP].proto
        
        proto_name = "UNKNOWN"
        if packet.haslayer(TCP):
            proto_name = "TCP"
        elif packet.haslayer(UDP):
            proto_name = "UDP"
        elif packet.haslayer(ICMP):
            proto_name = "ICMP"
            
        print(f"\n[+] [IP] {ip_src} -> {ip_dst} | Protocol: {proto_name}")
        
        if packet.haslayer(TCP) and packet[TCP].payload:
            payload_data = bytes(packet[TCP].payload)
            print(f"    [Payload Preview]: {payload_data[:60]}")
        elif packet.haslayer(UDP) and packet[UDP].payload:
            payload_data = bytes(packet[UDP].payload)
            print(f"    [Payload Preview]: {payload_data[:60]}")

def main():
    if os.name != 'nt' and os.getuid() != 0:
        print("[!] Error: This network sniffer requires administrative privileges.")
        print("[*] Please re-run using 'sudo python3 sniffer.py'")
        sys.exit(1)
        
    print("="*60)
    print("      CodeAlpha - Professional Network Packet Sniffer         ")
    print("="*60)
    print("[*] Monitoring network interface traffic... Press Ctrl+C to exit.")
    
    sniff(prn=packet_callback, store=0)

if __name__ == "__main__":
    main()