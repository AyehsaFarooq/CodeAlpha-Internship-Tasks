
from scapy.all import sniff, IP, IPv6, TCP, UDP, ICMP, DNS, Raw
from datetime import datetime


# Count captured packets
packet_count = 0


def analyze_packet(packet):
    global packet_count
    packet_count += 1

    print("\n" + "=" * 60)
    print(f"Packet Number: {packet_count}")
    print(f"Timestamp: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

    # Identify IP layer
    if IP in packet:
        source_ip = packet[IP].src
        destination_ip = packet[IP].dst
        protocol_number = packet[IP].proto

    elif IPv6 in packet:
        source_ip = packet[IPv6].src
        destination_ip = packet[IPv6].dst
        protocol_number = packet[IPv6].nh

    else:
        print("Non-IP packet captured")
        return

    # Identify protocol
    if TCP in packet:
        protocol = "TCP"
        source_port = packet[TCP].sport
        destination_port = packet[TCP].dport

    elif UDP in packet:
        protocol = "UDP"
        source_port = packet[UDP].sport
        destination_port = packet[UDP].dport

    elif ICMP in packet:
        protocol = "ICMP"
        source_port = "-"
        destination_port = "-"

    else:
        protocol = f"Other (IP Protocol {protocol_number})"
        source_port = "-"
        destination_port = "-"

    # Display packet information
    print(f"Source IP:      {source_ip}")
    print(f"Destination IP: {destination_ip}")
    print(f"Protocol:       {protocol}")
    print(f"Source Port:    {source_port}")
    print(f"Destination Port: {destination_port}")
    print(f"Packet Size:    {len(packet)} bytes")

    # Check for DNS
    if DNS in packet:
        dns_layer = packet[DNS]

        if dns_layer.qd:
            print(f"DNS Query:      {dns_layer.qd.qname}")

    # Display payload if available
    if Raw in packet:
        payload = bytes(packet[Raw].load)

        print("Payload:")
        print(payload[:100])

    print("=" * 60)



def start_sniffer():
    global packet_count

    print("Basic Network Sniffer Started")
    print("Capturing packets for 30 seconds...\n")

    try:
        sniff(
            prn=analyze_packet,
            store=False,
            timeout=30
        )

    except KeyboardInterrupt:
        print("\nSniffer manually stopped.")

    finally:
        print(f"\nTotal packets captured: {packet_count}")
        print("Sniffer finished.")



if __name__ == "__main__":
    start_sniffer()
