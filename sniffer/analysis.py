"""Filtering (tcpdump-style, simplified) and aggregate traffic statistics."""

from collections import Counter
from dataclasses import dataclass


def apply_filter(packets: list, proto: str | None = None, host: str | None = None,
                  port: int | None = None) -> list:
    """Simple filters, combinable — this isn't trying to reimplement BPF
    syntax, just the handful of filters people actually reach for most
    often when triaging a capture."""
    result = packets

    if proto:
        proto = proto.upper()
        result = [p for p in result if p.proto == proto]

    if host:
        result = [p for p in result if p.src_ip == host or p.dst_ip == host]

    if port:
        result = [p for p in result if p.sport == port or p.dport == port]

    return result


@dataclass
class TrafficStats:
    total_packets: int
    protocol_counts: dict
    top_talkers: list       # [(ip, count), ...]
    top_ports: list         # [(port, count), ...]
    dns_queries: list       # unique domains queried
    http_hosts: list        # unique Host headers seen (plaintext HTTP only)
    total_bytes: int


def compute_stats(packets: list, top_n: int = 10) -> TrafficStats:
    protocol_counts = Counter(p.proto for p in packets)

    talkers = Counter()
    for p in packets:
        talkers[p.src_ip] += 1
        talkers[p.dst_ip] += 1

    ports = Counter()
    for p in packets:
        if p.dport:
            ports[p.dport] += 1

    dns_queries = sorted({p.dns_query for p in packets if p.dns_query})
    http_hosts = sorted({p.http_host for p in packets if p.http_host})

    return TrafficStats(
        total_packets=len(packets),
        protocol_counts=dict(protocol_counts),
        top_talkers=talkers.most_common(top_n),
        top_ports=ports.most_common(top_n),
        dns_queries=dns_queries,
        http_hosts=http_hosts,
        total_bytes=sum(p.length for p in packets),
    )
