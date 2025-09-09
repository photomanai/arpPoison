import scapy.all as scapy
from scapy.layers import http

def listenPacs(iface):
    scapy.sniff(iface=iface, store=False, prn=analyzePackets)

def analyzePackets(packet):
    # packet.show()
    if packet.haslayer(http.HTTPRequest):
        if packet.haslayer(scapy.Raw):
            print(packet[scapy.Raw].load)

listenPacs("wlp3s0")