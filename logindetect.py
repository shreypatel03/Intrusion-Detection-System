from scapy.all import sniff, IP, TCP  # Import the necessary components from Scapy
import logging

# Configure logging
logging.basicConfig(filename='ids.log', level=logging.INFO)

syn_packets = {}  # Initialize a dictionary to count SYN packets

def log_attack(attack_type, src_ip):
    logging.info(f"{attack_type} detected from {src_ip}")

def detect_syn_scan(packet):
    # Check if the packet has a TCP layer and if the SYN flag is set
    if packet.haslayer(TCP) and packet[TCP].flags == "S":
        src_ip = packet[IP].src
        if src_ip not in syn_packets:
            syn_packets[src_ip] = 1
        else:
            syn_packets[src_ip] += 1

        # Threshold for SYN scan detection
        if syn_packets[src_ip] > 10:
            log_attack("SYN Scan", src_ip)
            print(f"Possible SYN scan detected from {src_ip}")

# Start sniffing on the default network interface
sniff(prn=detect_syn_scan, store=False)
