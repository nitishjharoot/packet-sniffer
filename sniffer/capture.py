"""
Two ways to get packets into the parser: live capture (needs root, real
interface) or pcap replay (works anywhere, no privileges needed). Split
out specifically so pcap replay — and therefore the whole test suite —
doesn't depend on root access or a real network.
"""

from scapy.all import sniff, rdpcap
from .parser import parse_packet, parse_packets


def replay_pcap(path: str) -> list:
    packets = rdpcap(path)
    return parse_packets(packets)


def live_capture(interface: str, count: int = 0, on_packet=None):
    """count=0 means capture indefinitely (until Ctrl+C). Requires root/
    CAP_NET_RAW to open a raw socket — an OS requirement, not something
    this code can bypass."""
    def _handle(pkt):
        info = parse_packet(pkt)
        if info and on_packet:
            on_packet(info)

    print(f"listening on {interface} (Ctrl+C to stop)...")
    sniff(iface=interface, prn=_handle, count=count, store=False)
