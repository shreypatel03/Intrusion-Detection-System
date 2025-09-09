from scapy.all import sniff, IP, TCP

syn_packets = {}

def detect_syn_scan(packet):
    if packet.haslayer(TCP) and packet[TCP].flags == "S":  # SYN flag
        src_ip = packet[IP].src
        if src_ip not in syn_packets:
            syn_packets[src_ip] = 1
        else:
            syn_packets[src_ip] += 1

        if syn_packets[src_ip] > 10:  # Threshold for SYN scan detection
            print(f"Possible SYN scan detected from {src_ip}")

# Start sniffing on the default network interface
sniff(prn=detect_syn_scan, store=False)