import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from sniffer.capture import replay_pcap
from sniffer.analysis import apply_filter, compute_stats

PCAP_PATH = os.path.join(os.path.dirname(__file__), "..", "sample_data", "demo_traffic.pcap")


def _load():
    return replay_pcap(PCAP_PATH)


def test_replay_loads_all_packets():
    packets = _load()
    assert len(packets) == 16


def test_protocol_breakdown_correct():
    packets = _load()
    stats = compute_stats(packets)
    assert stats.protocol_counts["TCP"] == 9
    assert stats.protocol_counts["UDP"] == 6
    assert stats.protocol_counts["ICMP"] == 1


def test_dns_query_extracted():
    packets = _load()
    stats = compute_stats(packets)
    assert "example.com" in stats.dns_queries


def test_http_host_extracted():
    packets = _load()
    stats = compute_stats(packets)
    assert "insecure-demo-site.test" in stats.http_hosts


def test_filter_by_protocol():
    packets = _load()
    udp_only = apply_filter(packets, proto="UDP")
    assert len(udp_only) == 6
    assert all(p.proto == "UDP" for p in udp_only)


def test_filter_by_host():
    packets = _load()
    filtered = apply_filter(packets, host="10.0.0.9")
    assert len(filtered) == 5
    assert all(p.src_ip == "10.0.0.9" or p.dst_ip == "10.0.0.9" for p in filtered)


def test_filter_by_port():
    packets = _load()
    filtered = apply_filter(packets, port=6000)
    assert len(filtered) == 5


def test_filters_combine():
    packets = _load()
    filtered = apply_filter(packets, proto="UDP", host="10.0.0.9", port=6000)
    assert len(filtered) == 5


def test_top_talkers_ranks_correctly():
    packets = _load()
    stats = compute_stats(packets)
    # 10.0.0.1 is the destination for almost everything in the demo pcap,
    # so it should be the single busiest talker
    assert stats.top_talkers[0][0] == "10.0.0.1"


def test_top_ports_includes_443():
    packets = _load()
    stats = compute_stats(packets)
    ports = dict(stats.top_ports)
    assert ports[443] == 8


def test_empty_filter_result_handled_gracefully():
    packets = _load()
    filtered = apply_filter(packets, host="192.168.99.99")
    stats = compute_stats(filtered)
    assert stats.total_packets == 0
    assert stats.top_talkers == []


if __name__ == "__main__":
    import traceback
    tests = [v for k, v in list(globals().items()) if k.startswith("test_")]
    passed = 0
    for t in tests:
        try:
            t()
            passed += 1
        except AssertionError:
            print(f"FAILED: {t.__name__}")
            traceback.print_exc()
    print(f"\n{passed}/{len(tests)} passed")
