#!/usr/bin/env python3
"""Dump SLB config from all partitions to JSON.

Usage:
    python lab_dump.py                          # standard dump
    python lab_dump.py --full                   # rich dump (+ cert metadata, aFlex text)
    python lab_dump.py --full -o rich_dump.json # custom output path
"""

import argparse
import json
import sys
from a10_client import A10Client


ENDPOINTS = [
    ("slb/server", "server-list"),
    ("slb/service-group", "service-group-list"),
    ("slb/virtual-server", "virtual-server-list"),
    ("slb/template/client-ssl", "client-ssl-list"),
    ("slb/template/server-ssl", "server-ssl-list"),
    ("slb/template/http", "http-list"),
    ("slb/template/persist/source-ip", "source-ip-list"),
    ("slb/template/persist/cookie", "cookie-list"),
    ("slb/template/cipher", "cipher-list"),
]


def dump_partition(client, partition, full=False):
    """Dump all SLB objects from a partition."""
    client.set_partition(partition)
    result = {"partition": partition}
    for path, list_key in ENDPOINTS:
        data = client.get(path)
        result[list_key] = data.get(list_key, [])

    if full:
        # Cert metadata
        result["cert-oper"] = fetch_cert_oper(client)
        # aFlex script text
        result["aflex-texts"] = fetch_aflex_texts(client, result)

    return result


def fetch_cert_oper(client):
    """Fetch cert metadata (CN, SANs, expiry, issuer) from ssl-cert oper."""
    try:
        data = client.get("slb/ssl-cert/oper")
        return data.get("ssl-cert", {}).get("oper", {}).get("ssl-certs", [])
    except Exception:
        return []


def fetch_aflex_texts(client, partition_data):
    """Fetch aFlex script text for all referenced scripts in this partition."""
    # Collect all aFlex names from virtual-server port-lists
    aflex_names = set()
    for vs in partition_data.get("virtual-server-list", []):
        for port in vs.get("port-list", []):
            for script in port.get("aflex-scripts", []):
                name = script.get("aflex", "")
                if name:
                    aflex_names.add(name)

    texts = {}
    for name in sorted(aflex_names):
        try:
            content = client.get_raw(f"file/aflex/{name}")
            if content:
                texts[name] = content
                print(f"  aFlex {name}: {len(content)} bytes", file=sys.stderr)
        except Exception:
            print(f"  aFlex {name}: fetch failed", file=sys.stderr)

    return texts


def main():
    ap = argparse.ArgumentParser(description="Dump A10 SLB config to JSON")
    ap.add_argument("-o", "--output", default="lab_config.json", help="Output file path")
    ap.add_argument("--full", action="store_true", help="Rich dump: include cert metadata + aFlex text")
    # Support legacy positional arg
    ap.add_argument("outfile", nargs="?", help=argparse.SUPPRESS)
    args = ap.parse_args()
    outfile = args.outfile or args.output

    client = A10Client()
    client.authenticate()
    try:
        # Device info
        version_data = client.get("version/oper")
        device_info = version_data.get("version", {}).get("oper", {})

        partitions = ["shared"] + client.get_partitions()
        dump = {
            "device": {
                "host": client.host,
                "acos_version": device_info.get("sw-version", ""),
                "platform": device_info.get("hw-platform", ""),
                "serial": device_info.get("serial-number", ""),
                "hostname": device_info.get("hostname", ""),
            },
            "partitions": [],
        }
        for p in partitions:
            print(f"Dumping {p}{'(full)' if args.full else ''}...", file=sys.stderr)
            dump["partitions"].append(dump_partition(client, p, full=args.full))

        with open(outfile, "w") as f:
            json.dump(dump, f, indent=2)
        print(f"Saved to {outfile} ({os.path.getsize(outfile)} bytes)", file=sys.stderr)
    finally:
        client.logoff()


import os

if __name__ == "__main__":
    main()
