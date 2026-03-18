#!/usr/bin/env python3
"""
A10 Config Drift Detection — main entry point.

Usage:
    python run.py seeds/lab_test.json
    python run.py seeds/lab_test.json --json
    python run.py seeds/lab_test.json --offline dumps/dc1.json dumps/dc2.json
"""

import argparse
import json
import os
import sys

from collector import collect_site_live, collect_site_offline
from normalizer import normalize_vip
from comparator import compare_vip_group
from html_report import render_drift_report


def load_seed(path):
    with open(path) as f:
        return json.load(f)


def resolve_credentials(site_name):
    """Resolve credentials from env vars: A10_{SITE}_USER, A10_{SITE}_PASS."""
    prefix = f"A10_{site_name.upper().replace('-', '_')}"
    return os.getenv(f"{prefix}_USER", "admin"), os.getenv(f"{prefix}_PASS", "")


def get_vip_ips_for_site(vip_group, site_name):
    """Get the IP(s) for a VIP group at a specific site."""
    ips = vip_group.get("ips", "")
    if isinstance(ips, str):
        return ips  # same IP all sites
    return ips.get(site_name, "")


def main():
    ap = argparse.ArgumentParser(description="A10 Config Drift Detection")
    ap.add_argument("seed", help="Path to seed JSON file")
    ap.add_argument("--json", action="store_true", help="Output raw JSON instead of text")
    ap.add_argument("--html", help="Output HTML report to this path")
    ap.add_argument("--offline", nargs="*", help="Offline dump files (one per site, in site order)")
    ap.add_argument("--aflex-dir", default="aflex", help="aFlex scripts directory")
    args = ap.parse_args()

    seed = load_seed(args.seed)
    sites = seed.get("sites", [])
    vip_groups = seed.get("vip_groups", [])
    aflex_dir = seed.get("aflex_dir", args.aflex_dir)

    if not sites or not vip_groups:
        print("Seed file must have 'sites' and 'vip_groups'.", file=sys.stderr)
        sys.exit(1)

    # Collect data from each site
    site_data = {}
    for i, site in enumerate(sites):
        site_name = site["name"]
        print(f"Collecting {site_name}...", file=sys.stderr)

        # Get all VIP IPs for this site
        vip_ips = []
        for vg in vip_groups:
            ip = get_vip_ips_for_site(vg, site_name)
            if ip:
                vip_ips.append(ip)

        if args.offline and i < len(args.offline):
            site_data[site_name] = collect_site_offline(args.offline[i], vip_ips, aflex_dir)
        else:
            username, password = resolve_credentials(site_name)
            if not password:
                password = os.getenv("A10_PASSWORD", "")
            host = site.get("host", "")
            site_data[site_name] = collect_site_live(host, username, password, vip_ips, aflex_dir)

        print(f"  {site_name}: {len(site_data[site_name].get('vips', {}))} VIPs collected", file=sys.stderr)

    # Normalize and compare per VIP group
    results = {
        "application": seed.get("application", ""),
        "owner": seed.get("owner", ""),
        "sites": {name: {"host": sd.get("host"), "acos": sd.get("acos_version"), "hostname": sd.get("hostname")} for name, sd in site_data.items()},
        "comparisons": [],
    }

    for vg in vip_groups:
        label = vg.get("label", "")
        site_fps = {}
        for site in sites:
            site_name = site["name"]
            ip = get_vip_ips_for_site(vg, site_name)
            collected = site_data.get(site_name, {}).get("vips", {}).get(ip)
            if collected:
                site_fps[site_name] = normalize_vip(collected)
            else:
                site_fps[site_name] = {"error": f"VIP {ip} not collected"}

        comparison = compare_vip_group(site_fps)
        comparison["label"] = label
        comparison["ips"] = {site["name"]: get_vip_ips_for_site(vg, site["name"]) for site in sites}
        comparison["fingerprints"] = site_fps
        results["comparisons"].append(comparison)

    # Output
    if args.html:
        render_drift_report(results, args.html)
        print(f"HTML report: {args.html}", file=sys.stderr)
    elif args.json:
        print(json.dumps(results, indent=2, default=str))
    else:
        print_text_report(results)


def print_text_report(results):
    """Simple text report — placeholder until HTML report is built."""
    print(f"Application: {results['application']}")
    print(f"Owner: {results['owner']}")
    site_strs = [f"{n} ({s.get('hostname', '?')})" for n, s in results['sites'].items()]
    print(f"Sites: {', '.join(site_strs)}")
    print("=" * 70)

    total_match = total_drift = total_missing = total_warning = 0

    for comp in results["comparisons"]:
        label = comp.get("label", "?")
        ips = comp.get("ips", {})
        ip_str = ", ".join(f"{s}={ip}" for s, ip in ips.items())
        status = comp.get("status", "")

        if status == "MISSING":
            print(f"\n{label} ({ip_str}) — MISSING")
            print(f"  Found on: {comp.get('found_on', [])}")
            print(f"  Errors: {comp.get('errors', {})}")
            total_missing += 1
            continue

        summary = comp.get("summary", {})
        total_match += summary.get("match", 0)
        total_drift += summary.get("drift", 0)
        total_missing += summary.get("missing", 0)
        total_warning += summary.get("warning", 0)

        print(f"\n{label} ({ip_str})")

        for port in comp.get("ports", []):
            port_status = port.get("status", "MATCH")
            icon = {"MATCH": "[OK]", "DRIFT": "[!!]", "MISSING": "[??]", "WARNING": "[??]"}.get(port_status, "[??]")
            print(f"  {icon} {port['port']}/{port['protocol']}")

            if port_status == "MISSING":
                print(f"      Missing on: {port.get('missing_on', [])}")
                continue

            for field_name, field_data in port.get("fields", {}).items():
                if field_data.get("status") == "MATCH":
                    continue
                status = field_data["status"]
                if "drifts" in field_data:
                    for drift in field_data["drifts"]:
                        vals = drift.get("values", {})
                        reason = drift.get("reason", "")
                        val_str = ", ".join(f"{s}={v}" for s, v in vals.items())
                        extra = f" ({reason})" if reason else ""
                        print(f"      {status}: {drift['field']} — {val_str}{extra}")
                elif "reason" in field_data:
                    print(f"      {status}: {field_name} — {field_data['reason']}")
                else:
                    print(f"      {status}: {field_name}")

    print(f"\n{'=' * 70}")
    print(f"Summary: {total_match} match, {total_drift} drift, {total_missing} missing, {total_warning} warning")


if __name__ == "__main__":
    main()
