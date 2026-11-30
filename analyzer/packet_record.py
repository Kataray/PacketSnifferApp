# Katarina Mantay -- 11/20/2026
from scapy.all import IP, IPv6, TCP, UDP, ICMP
from scapy.layers.inet6 import _ICMPv6, _IPv6ExtHdr
from scapy.packet import NoPayload

# holds info about one packet
# holds : time it was captured, src/dest ips + ports, protocol (TCP/UDP/ICMP/Other), size of packet, summary from scapy, OG packet
class PacketRecord:
    def __init__(self, timestamp, src_ip, dest_ip, src_port, dest_port, protocol, length, info, raw_scapy_packet):
        self.timestamp = timestamp
        self.src_ip = src_ip
        self.dest_ip = dest_ip
        self.src_port = src_port
        self.dest_port = dest_port
        self.protocol = protocol
        self.length = length
        self.info = info
        self.raw_scapy_packet = raw_scapy_packet

def packet_to_record(packet):

    # defaults incase they arent found
    src_ip = "-"
    dest_ip = "-"
    src_port = "-"
    dest_port = "-"
    protocol = "Other"

    timestamp = float(packet.time)
    length = len(packet)
    info = packet.summary()

        # Find the outer IP header after Ethernet or other link-layer headers.
    network = packet
    while not isinstance(network, (IP, IPv6, NoPayload)):
        network = network.payload

    if isinstance(network, (IP, IPv6)):
        src_ip = network.src
        dest_ip = network.dst

    if isinstance(network, IPv6):
        protocol = "IPv6"
        transport = network.payload

        # IPv6 may have extension headers before TCP, UDP, or ICMPv6.
        while isinstance(transport, _IPv6ExtHdr):
            transport = transport.payload
    else:
        transport = packet.getlayer(TCP) or packet.getlayer(UDP) or packet.getlayer(ICMP)

    if isinstance(transport, (TCP, UDP)):
        protocol = "TCP" if isinstance(transport, TCP) else "UDP"
        src_port = str(transport.sport)
        dest_port = str(transport.dport)
    elif isinstance(transport, ICMP):
        protocol = "ICMP"
    elif isinstance(transport, _ICMPv6):
        protocol = "ICMPv6"

    return PacketRecord(timestamp, src_ip, dest_ip, src_port, dest_port, protocol, length, info, packet)