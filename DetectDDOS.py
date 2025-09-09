from scapy.all import sniff, IP  # Import sniff and IP from Scapy
from collections import defaultdict

# Dictionary to count traffic per destination IP
traffic_count = defaultdict(int)
threshold = 100  # Number of packets per second to trigger alert

def detect_dos(packet):
    # Check if the packet has an IP layer
    if packet.haslayer(IP):
        dest_ip = packet[IP].dst
        traffic_count[dest_ip] += 1
        
        if traffic_count[dest_ip] > threshold:
            print(f"Possible DoS attack on {dest_ip}")
            traffic_count[dest_ip] = 0  # Reset after alert

# Start sniffing on the default network interface
sniff(prn=detect_dos, store=False)
