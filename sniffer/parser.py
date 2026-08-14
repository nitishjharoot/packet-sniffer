"""
Converts raw scapy packets into a plain PacketInfo record. Keeping this
separate from however the packet arrived (live interface vs. pcap file)
means the parsing and analysis logic can be tested against a pcap file
without needing root privileges — only live capture needs elevation,
which is an OS requirement for raw sockets, not something code can
work around.
"""

from dataclasses import dataclass
from scapy.all import IP, TCP, UDP, ICMP, DNS, DNSQR, Raw


@dataclass
class PacketInfo:
    timestamp: float
    src_ip: str
    dst_ip: str
    proto: str          # TCP, UDP, ICMP
    sport: int | None
    dport: int | None
    length: int
    flags: str           # TCP flags as string, e.g. "S", "SA", "PA"
    dns_query: str | None = None
    http_host: str | None = None


def parse_packet(pkt) -> PacketInfo | None:
    if IP not in pkt:
        return None

    ip = pkt[IP]
    length = len(pkt)
    dns_query = None
    http_host = None

    if TCP in pkt:
        tcp = pkt[TCP]
        proto, sport, dport, flags = "TCP", tcp.sport, tcp.dport, str(tcp.flags)

        if Raw in pkt and (dport == 80 or sport == 80):
            try:
                payload = bytes(pkt[Raw].load).decode(errors="replace")
                for line in payload.split("\r\n"):
                    if line.lower().startswith("host:"):
                        http_host = line.split(":", 1)[1].strip()
                        break
            except Exception:
                pass

    elif UDP in pkt:
        udp = pkt[UDP]
        proto, sport, dport, flags = "UDP", udp.sport, udp.dport, ""

        if DNS in pkt and pkt.haslayer(DNSQR):
            try:
                dns_query = pkt[DNSQR].qname.decode(errors="replace").rstrip(".")
            except Exception:
                pass

    elif ICMP in pkt:
        proto, sport, dport, flags = "ICMP", None, None, ""

    else:
        return None

    return PacketInfo(
        timestamp=float(pkt.time),
        src_ip=ip.src,
        dst_ip=ip.dst,
        proto=proto,
        sport=sport,
        dport=dport,
        length=length,
        flags=flags,
        dns_query=dns_query,
        http_host=http_host,
    )


def parse_packets(packets) -> list[PacketInfo]:
    result = []
    for pkt in packets:
        info = parse_packet(pkt)
        if info:
            result.append(info)
    return result
