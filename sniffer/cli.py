import argparse
import sys

from sniffer.capture import replay_pcap, live_capture
from sniffer.analysis import apply_filter, compute_stats


def _print_packet_line(p):
    src = f"{p.src_ip}:{p.sport}" if p.sport else p.src_ip
    dst = f"{p.dst_ip}:{p.dport}" if p.dport else p.dst_ip
    extra = ""
    if p.dns_query:
        extra = f"  DNS query: {p.dns_query}"
    elif p.http_host:
        extra = f"  HTTP Host: {p.http_host}"
    print(f"{p.proto:<5} {src:<22} -> {dst:<22} len={p.length}{extra}")


def _print_stats(stats):
    print(f"\n{stats.total_packets} packets, {stats.total_bytes} bytes total\n")

    print("Protocol breakdown:")
    for proto, count in sorted(stats.protocol_counts.items(), key=lambda x: -x[1]):
        print(f"  {proto:<6} {count}")

    if stats.top_talkers:
        print("\nTop talkers (by packet count):")
        for ip, count in stats.top_talkers:
            print(f"  {ip:<18} {count}")

    if stats.top_ports:
        print("\nTop destination ports:")
        for port, count in stats.top_ports:
            print(f"  {port:<6} {count}")

    if stats.dns_queries:
        print("\nDNS queries seen:")
        for q in stats.dns_queries:
            print(f"  {q}")

    if stats.http_hosts:
        print("\nPlaintext HTTP hosts seen (worth flagging — no encryption):")
        for h in stats.http_hosts:
            print(f"  {h}")


def cmd_replay(args):
    packets = replay_pcap(args.pcap)
    filtered = apply_filter(packets, proto=args.proto, host=args.host, port=args.port)

    print(f"loaded {len(packets)} packet(s) from {args.pcap}"
          + (f", {len(filtered)} after filtering" if len(filtered) != len(packets) else ""))

    if args.list:
        for p in filtered:
            _print_packet_line(p)

    _print_stats(compute_stats(filtered))


def cmd_live(args):
    def on_packet(p):
        _print_packet_line(p)

    try:
        live_capture(args.interface, count=args.count, on_packet=on_packet)
    except PermissionError:
        print("error: live capture needs elevated privileges (try sudo)", file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        print("\nstopped")


def build_parser():
    ap = argparse.ArgumentParser(prog="sniffer", description="Packet sniffer with protocol breakdown and traffic stats.")
    sub = ap.add_subparsers(dest="command", required=True)

    p_replay = sub.add_parser("replay", help="analyze a pcap file (no root needed)")
    p_replay.add_argument("pcap")
    p_replay.add_argument("--proto", help="filter by protocol: TCP, UDP, ICMP")
    p_replay.add_argument("--host", help="filter by IP (source or destination)")
    p_replay.add_argument("--port", type=int, help="filter by port (source or destination)")
    p_replay.add_argument("--list", action="store_true", help="print every matching packet, not just stats")
    p_replay.set_defaults(func=cmd_replay)

    p_live = sub.add_parser("live", help="capture live traffic (requires root)")
    p_live.add_argument("interface")
    p_live.add_argument("-c", "--count", type=int, default=0, help="stop after N packets (default: run until Ctrl+C)")
    p_live.set_defaults(func=cmd_live)

    return ap


def main():
    args = build_parser().parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
