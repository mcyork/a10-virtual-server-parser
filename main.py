#!/usr/bin/env python3
"""
A10 Virtual Server Parser — trace full dependency tree across partitions.

Usage:
    python main.py --from-file sample.json --aflex-dir aflex         # offline
    python main.py --from-file sample.json --name VS_APP_ROUTED      # trace one
    python main.py                                                    # live, all partitions
    python main.py --partition dmz1                                   # live, one partition
    python main.py --name VS_WEB --partition dmz1                     # live, one VS in one partition
    python main.py --json                                             # JSON output
"""

import argparse
import json
import os
import sys

from a10_client import A10Client
from models import VirtualServer
from tracer import Tracer
from formatter import format_trace


def load_offline(path: str) -> tuple:
    """Load full dataset from a file."""
    with open(path) as f:
        data = json.load(f)
    if isinstance(data, list):
        return data, [], [], []
    vs = data.get("virtual-server-list", [])
    if not vs and "virtual-server" in data:
        vs = [data["virtual-server"]]
    return (
        vs,
        data.get("service-group-list", []),
        data.get("server-list", []),
        data.get("client-ssl-list", []),
    )


def trace_partition(client, partition, name_filter=None, aflex_dir=None):
    """Trace all (or one) virtual server in a partition. Returns list of trace dicts."""
    client.set_partition(partition)
    if name_filter:
        data = client.get(f"slb/virtual-server/{name_filter}")
        vs_list = [data["virtual-server"]] if data.get("virtual-server") else []
    else:
        data = client.get("slb/virtual-server")
        vs_list = data.get("virtual-server-list", [])
    if not vs_list:
        return []
    tracer = Tracer(client=client, aflex_dir=aflex_dir)
    servers = [VirtualServer.from_axapi(v) for v in vs_list]
    return [(partition, tracer.trace(vs)) for vs in servers]


def main():
    ap = argparse.ArgumentParser(description="A10 Thunder virtual-server dependency tracer")
    ap.add_argument("--name", help="Virtual server name (default: all)")
    ap.add_argument("--json", action="store_true", help="Output full traced JSON")
    ap.add_argument("--from-file", help="Parse from saved JSON file instead of live aXAPI")
    ap.add_argument("--aflex-dir", help="Directory containing aFlex scripts")
    ap.add_argument("--partition", help="Specific partition (default: all partitions + shared)")
    args = ap.parse_args()

    if args.from_file:
        vs_list, sg_list, srv_list, ssl_list = load_offline(args.from_file)
        if args.name:
            vs_list = [v for v in vs_list if v.get("name") == args.name]
        tracer = Tracer(service_groups=sg_list, servers=srv_list, ssl_templates=ssl_list, aflex_dir=args.aflex_dir)
        servers = [VirtualServer.from_axapi(v) for v in vs_list]
        results = [("offline", tracer.trace(vs)) for vs in servers]
    else:
        if not os.getenv("A10_HOST"):
            print("Error: A10_HOST not set. Use --from-file or set env vars.", file=sys.stderr)
            sys.exit(1)
        client = A10Client()
        client.authenticate()
        results = []
        try:
            if args.partition:
                partitions = [args.partition]
            else:
                partitions = ["shared"] + client.get_partitions()
            for part in partitions:
                results.extend(trace_partition(client, part, args.name, args.aflex_dir))
        finally:
            client.logoff()

    if not results:
        print("No virtual servers found.", file=sys.stderr)
        sys.exit(1)

    if args.json:
        output = [{"partition": p, **t} for p, t in results]
        print(json.dumps(output, indent=2))
    else:
        current_part = None
        for part, trace in results:
            if part != current_part:
                if current_part is not None:
                    print()
                print(f"[partition: {part}]")
                current_part = part
            print(format_trace(trace))
            print()


if __name__ == "__main__":
    main()
