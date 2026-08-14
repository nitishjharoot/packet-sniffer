"""
Builds a synthetic pcap covering every protocol/feature the parser
handles — TCP, UDP, ICMP, a DNS query, and a plaintext HTTP request with
a Host header — purely from constructed scapy packets. No real network
traffic involved, which means the test suite and demo are fully
reproducible without needing to actually generate real traffic.
"""

import time
from scapy.all import IP, TCP, UDP, ICMP, DNS, DNSQR, Raw, wrpcap


def build_demo_pcap(path: str):
    packets = []
    t = time.time()

    def add(pkt, dt=0.2):
        nonlocal t
        pkt.time = t
        packets.append(pkt)
        t += dt

    # some background TCP traffic (a few different "hosts" talking)
    for i in range(8):
        add(IP(src=f"10.0.0.{5+i%3}", dst="10.0.0.1") / TCP(sport=40000+i, dport=443, flags="S"))

    # a DNS query
    add(IP(src="10.0.0.5", dst="8.8.8.8") / UDP(sport=51000, dport=53) /
        DNS(rd=1, qd=DNSQR(qname="example.com")))

    # a plaintext HTTP request with a Host header (the kind of thing that
    # justifies "always use HTTPS" as more than a slogan)
    http_payload = b"GET /login HTTP/1.1\r\nHost: insecure-demo-site.test\r\nUser-Agent: demo\r\n\r\n"
    add(IP(src="10.0.0.5", dst="93.184.216.34") /
        TCP(sport=52000, dport=80, flags="PA") / Raw(load=http_payload))

    # an ICMP ping
    add(IP(src="10.0.0.5", dst="10.0.0.1") / ICMP())

    # a UDP burst to one port (the kind of thing "top ports" stats should surface)
    for i in range(5):
        add(IP(src="10.0.0.9", dst="10.0.0.1") / UDP(sport=53000+i, dport=6000))

    wrpcap(path, packets)
    print(f"wrote {len(packets)} synthetic packets to {path}")


if __name__ == "__main__":
    build_demo_pcap("sample_data/demo_traffic.pcap")
