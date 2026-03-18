#!/usr/bin/env python3
"""
Generate a full VIP report from just an IP address.

Usage:
    python report.py 10.10.1.200
    python report.py 10.10.1.200 --json
"""

import argparse
import json
import sys

from a10_client import A10Client
from models import VirtualServer
from tracer import Tracer


def build_vip_index(client):
    """Scan all partitions once, return {ip: (partition, vs_name)}."""
    index = {}
    partitions = ["shared"] + client.get_partitions()
    for part in partitions:
        client.set_partition(part)
        data = client.get("slb/virtual-server")
        for vs in data.get("virtual-server-list", []):
            ip = vs.get("ip-address") or vs.get("ipv6-address", "")
            if ip:
                index[ip] = (part, vs.get("name", ""))
    return index


def find_vs_by_ip(client, ip):
    """Search all partitions for a virtual-server matching the given IP. Returns (partition, raw_vs)."""
    partitions = ["shared"] + client.get_partitions()
    for part in partitions:
        client.set_partition(part)
        data = client.get("slb/virtual-server")
        for vs in data.get("virtual-server-list", []):
            if vs.get("ip-address") == ip or vs.get("ipv6-address") == ip:
                return part, vs
    return None, None


def build_report(client, partition, vs_raw, aflex_dir=None):
    """Build full report dict for a virtual-server."""
    client.set_partition(partition)
    tracer = Tracer(client=client, aflex_dir=aflex_dir)
    vs = VirtualServer.from_axapi(vs_raw)
    trace = tracer.trace(vs)

    # Enrich with template details
    report = {
        "lookup_method": "ip_address",
        "partition": partition,
        **trace,
        "templates": {},
    }

    # Collect all unique template names from ports
    client_ssl_names = set()
    server_ssl_names = set()
    http_names = set()
    persist_cookie_names = set()
    persist_srcip_names = set()
    cipher_names = set()

    for port in vs_raw.get("port-list", []):
        if port.get("template-client-ssl"):
            client_ssl_names.add(port["template-client-ssl"])
        if port.get("template-server-ssl"):
            server_ssl_names.add(port["template-server-ssl"])
        if port.get("template-http"):
            http_names.add(port["template-http"])
        if port.get("template-persist-cookie"):
            persist_cookie_names.add(port["template-persist-cookie"])
        if port.get("template-persist-source-ip"):
            persist_srcip_names.add(port["template-persist-source-ip"])

    # Fetch cert metadata for this partition
    cert_meta = {}
    try:
        cert_oper = client.get("slb/ssl-cert/oper").get("ssl-cert", {}).get("oper", {}).get("ssl-certs", [])
        for c in cert_oper:
            cert_meta[c.get("name", "")] = {
                "cn": c.get("common-name", ""),
                "subject": c.get("subject", ""),
                "issuer": c.get("issuer", ""),
                "notbefore": c.get("notbefore", ""),
                "notafter": c.get("notafter", ""),
                "serial": c.get("serial", ""),
                "status": c.get("status", ""),
            }
    except Exception:
        pass

    # Fetch client-ssl details
    for name in client_ssl_names:
        try:
            data = client.get(f"slb/template/client-ssl/{name}").get("client-ssl", {})
            certs = data.get("certificate-list", [])
            cert_details = []
            for c in certs:
                cert_name = c.get("cert", "")
                chain_name = c.get("chain-cert", "")
                detail = {"cert": cert_name, "key": c.get("key"), "chain": chain_name}
                # Merge cert oper metadata
                if cert_name in cert_meta:
                    cm = cert_meta[cert_name]
                    detail["cn"] = cm.get("cn", "")
                    detail["subject"] = cm.get("subject", "")
                    detail["issuer"] = cm.get("issuer", "")
                    detail["notbefore"] = cm.get("notbefore", "")
                    detail["notafter"] = cm.get("notafter", "")
                    detail["serial"] = cm.get("serial", "")
                # Chain cert metadata
                if chain_name in cert_meta:
                    cm = cert_meta[chain_name]
                    detail["chain_cn"] = cm.get("cn", "")
                    detail["chain_issuer"] = cm.get("issuer", "")
                cert_details.append(detail)
            report["templates"][f"client-ssl:{name}"] = {
                "type": "client-ssl",
                "name": name,
                "version": data.get("version"),
                "dgversion": data.get("dgversion"),
                "template_cipher": data.get("template-cipher", ""),
                "certificates": cert_details,
            }
            if data.get("template-cipher"):
                cipher_names.add(data["template-cipher"])
        except Exception:
            pass

    # Fetch server-ssl details
    for name in server_ssl_names:
        try:
            data = client.get(f"slb/template/server-ssl/{name}").get("server-ssl", {})
            report["templates"][f"server-ssl:{name}"] = {
                "type": "server-ssl",
                "name": name,
                "version": data.get("version"),
                "dgversion": data.get("dgversion"),
                "cipher_template": data.get("cipher-template", ""),
                "dh_type": data.get("dh-type", ""),
                "ec_list": [e.get("ec") for e in data.get("ec-list", [])],
                "ca_certs": [{"name": c.get("ca-cert"), "shared": bool(c.get("ca-cert-partition-shared"))} for c in data.get("ca-certs", [])],
                "cert_error_handling": [e.get("error-type") for e in data.get("server-certificate-error", [])],
            }
            if data.get("cipher-template"):
                cipher_names.add(data["cipher-template"])
        except Exception:
            pass

    # Fetch HTTP template details
    for name in http_names:
        try:
            data = client.get(f"slb/template/http/{name}").get("http", {})
            report["templates"][f"http:{name}"] = {
                "type": "http",
                "name": name,
                "compression": bool(data.get("compression-enable")),
                "redirect": bool(data.get("redirect")),
            }
        except Exception:
            pass

    # Fetch persist details
    for name in persist_cookie_names:
        try:
            data = client.get(f"slb/template/persist/cookie/{name}").get("cookie", {})
            report["templates"][f"persist-cookie:{name}"] = {
                "type": "persist-cookie",
                "name": name,
                "expire": data.get("expire", 0),
            }
        except Exception:
            pass

    for name in persist_srcip_names:
        try:
            data = client.get(f"slb/template/persist/source-ip/{name}").get("source-ip", {})
            report["templates"][f"persist-source-ip:{name}"] = {
                "type": "persist-source-ip",
                "name": name,
            }
        except Exception:
            pass

    # Fetch cipher template details
    for name in cipher_names:
        try:
            data = client.get(f"slb/template/cipher/{name}").get("cipher", {})
            report["templates"][f"cipher:{name}"] = {
                "type": "cipher",
                "name": name,
                "suites": [c.get("cipher-suite") for c in data.get("cipher-cfg", [])],
            }
        except Exception:
            pass

    # Fetch aFlex script text
    aflex_texts = {}
    for port in vs_raw.get("port-list", []):
        for script in port.get("aflex-scripts", []):
            name = script.get("aflex", "")
            if name and name not in aflex_texts:
                try:
                    aflex_texts[name] = client.get_raw(f"file/aflex/{name}")
                except Exception:
                    if aflex_dir:
                        import os
                        for ext in ("", ".txt", ".aflex", ".tcl"):
                            path = os.path.join(aflex_dir, f"{name}{ext}")
                            if os.path.isfile(path):
                                with open(path) as f:
                                    aflex_texts[name] = f.read()
                                break
    report["aflex_texts"] = aflex_texts

    return report


def format_report(r):
    """Render report as human-readable text."""
    lines = []
    lines.append(f"VIP Report: {r['virtual_server']}")
    lines.append(f"{'=' * 60}")
    lines.append(f"IP Address:   {r['ip_address']}")
    lines.append(f"Partition:    {r['partition']}")
    lines.append(f"Status:       {r['status']}")
    if r.get("description"):
        lines.append(f"Description:  {r['description']}")
    if r.get("vrid"):
        lines.append(f"VRID:         {r['vrid']}")
    if r.get("template_policy"):
        lines.append(f"Policy:       {r['template_policy']}")

    lines.append("")
    lines.append("PORTS")
    lines.append("-" * 60)

    for port in r.get("ports", []):
        lines.append(f"  {port['port_number']}/{port['protocol']} [{port['action']}]")

        ssl = port.get("ssl", {})
        if ssl.get("client"):
            c = ssl["client"]
            tpl_key = f"client-ssl:{c['name']}"
            tpl = r["templates"].get(tpl_key, {})
            ver = f"TLS {_tls_ver(tpl.get('dgversion'))}-{_tls_ver(tpl.get('version'))}" if tpl else ""
            cipher = tpl.get("template_cipher", "")
            cert_info = c.get("cert", "?")
            chain_info = c.get("chain", "")
            lines.append(f"    Client SSL: {c['name']}")
            lines.append(f"      Cert: {cert_info}" + (f"  Chain: {chain_info}" if chain_info else ""))
            if ver:
                lines.append(f"      TLS: {ver}")
            if cipher:
                lines.append(f"      Cipher template: {cipher}")

        if ssl.get("server"):
            sname = ssl["server"]
            tpl_key = f"server-ssl:{sname}"
            tpl = r["templates"].get(tpl_key, {})
            lines.append(f"    Server SSL: {sname}")
            if tpl:
                ver = f"TLS {_tls_ver(tpl.get('dgversion'))}-{_tls_ver(tpl.get('version'))}"
                lines.append(f"      TLS: {ver}")
                if tpl.get("cipher_template"):
                    lines.append(f"      Cipher template: {tpl['cipher_template']}")
                if tpl.get("dh_type"):
                    lines.append(f"      DH: {tpl['dh_type']}")
                if tpl.get("ec_list"):
                    lines.append(f"      EC: {', '.join(tpl['ec_list'])}")
                for ca in tpl.get("ca_certs", []):
                    shared = " (shared)" if ca.get("shared") else ""
                    lines.append(f"      CA trust: {ca['name']}{shared}")
                if tpl.get("cert_error_handling"):
                    lines.append(f"      Cert errors: {', '.join(tpl['cert_error_handling'])}")

        if port.get("template_http"):
            lines.append(f"    HTTP template: {port['template_http']}")

        persist = port.get("persistence", {})
        if persist.get("cookie"):
            tpl = r["templates"].get(f"persist-cookie:{persist['cookie']}", {})
            expire = f" (expire={tpl['expire']}s)" if tpl.get("expire") else ""
            lines.append(f"    Persistence: cookie — {persist['cookie']}{expire}")
        if persist.get("source_ip"):
            lines.append(f"    Persistence: source-ip — {persist['source_ip']}")

        # Static service-group
        sg = port.get("service_group")
        if sg:
            lines.append(f"    Service Group: {sg['name']} ({sg['lb_method']})")
            if sg.get("health_check"):
                lines.append(f"      Health check: {sg['health_check']}")
            for m in sg.get("members", []):
                w = f"  weight={m['weight']}" if m.get("weight", 1) != 1 else ""
                lines.append(f"      -> {m['server_name']} ({m['ip_address']}:{m['port']}){w}")

        # aFlex-routed pools
        via = port.get("service_groups_via_aflex", [])
        if via:
            lines.append(f"    Pool selection: via aFlex")
            for entry in via:
                cond = entry.get("condition", "")
                src = entry.get("source_aflex", "")
                label = f"{cond}" if cond else "unconditional"
                lines.append(f"      [{label}] -> {entry['name']} ({entry.get('lb_method','?')})")
                if entry.get("health_check"):
                    lines.append(f"        Health check: {entry['health_check']}")
                for m in entry.get("members", []):
                    w = f"  weight={m['weight']}" if m.get("weight", 1) != 1 else ""
                    lines.append(f"        -> {m['server_name']} ({m['ip_address']}:{m['port']}){w}")
        elif not sg:
            aflex_pools = port.get("aflex_pools", [])
            unresolved = [a["script"] for a in aflex_pools if not a["pools"]] if aflex_pools else []
            if unresolved:
                lines.append(f"    WARNING: No service-group, aFlex missing @pool hints: {', '.join(unresolved)}")
            elif not aflex_pools:
                lines.append(f"    WARNING: No service-group and no aFlex — port has no backends")

        lines.append("")

    # Cipher suites summary
    cipher_tpls = {k: v for k, v in r["templates"].items() if v["type"] == "cipher"}
    if cipher_tpls:
        lines.append("CIPHER SUITES")
        lines.append("-" * 60)
        for key, ct in cipher_tpls.items():
            lines.append(f"  {ct['name']}:")
            for i, suite in enumerate(ct.get("suites", []), 1):
                lines.append(f"    {i}. {suite}")
        lines.append("")

    return "\n".join(lines)


def _tls_ver(code):
    """Convert dgversion/version code to TLS version string."""
    if code is None:
        return "?"
    return {30: "1.0", 31: "1.0", 32: "1.2", 33: "1.3", 34: "1.3"}.get(code, str(code))


def build_doc_data(reports, host="", hostname="", acos_version=""):
    """Build data structure for HTML doc report from full report dicts."""
    vips = []
    for r in reports:
        tpls = r.get("templates", {})
        ports_out = []
        for port in r.get("ports", []):
            p = {
                "port": port.get("port_number", 0),
                "protocol": port.get("protocol", ""),
                "action": port.get("action", "enable"),
            }
            # Client SSL — resolve from templates
            ssl_client = port.get("ssl", {}).get("client")
            if ssl_client:
                tpl_name = ssl_client.get("name", "")
                tpl = tpls.get(f"client-ssl:{tpl_name}", {})
                certs = tpl.get("certificates", [{}])
                cert = certs[0] if certs else {}
                p["client_ssl"] = {
                    "template_name": tpl_name,
                    "tls_min": _tls_ver(tpl.get("dgversion")),
                    "tls_max": _tls_ver(tpl.get("version")),
                    "cipher_template": tpl.get("template_cipher", ""),
                    "cert_name": cert.get("cert", ""),
                    "cert_cn": cert.get("cn", cert.get("cert", "")),
                    "cert_subject": cert.get("subject", ""),
                    "cert_issuer": cert.get("issuer", ""),
                    "cert_notbefore": cert.get("notbefore", ""),
                    "cert_notafter": cert.get("notafter", ""),
                    "cert_serial": cert.get("serial", ""),
                    "cert_chain": cert.get("chain", ""),
                    "cert_chain_cn": cert.get("chain_cn", ""),
                    "cert_chain_issuer": cert.get("chain_issuer", ""),
                }
                # Resolve cipher suites
                cipher_name = tpl.get("template_cipher", "")
                cipher_tpl = tpls.get(f"cipher:{cipher_name}", {})
                if cipher_tpl:
                    p["client_ssl"]["cipher_suites"] = cipher_tpl.get("suites", [])

            # Server SSL
            ssl_server = port.get("ssl", {}).get("server")
            if ssl_server:
                tpl = tpls.get(f"server-ssl:{ssl_server}", {})
                p["server_ssl"] = {
                    "template_name": ssl_server,
                    "tls_min": _tls_ver(tpl.get("dgversion")),
                    "tls_max": _tls_ver(tpl.get("version")),
                    "cipher_template": tpl.get("cipher_template", ""),
                    "dh": tpl.get("dh_type", ""),
                    "ec": tpl.get("ec_list", []),
                    "ca_trust": [c.get("name", "") for c in tpl.get("ca_certs", [])],
                    "cert_error": tpl.get("cert_error_handling", []),
                }
                cipher_name = tpl.get("cipher_template", "")
                cipher_tpl = tpls.get(f"cipher:{cipher_name}", {})
                if cipher_tpl:
                    p["server_ssl"]["cipher_suites"] = cipher_tpl.get("suites", [])

            # HTTP template
            if port.get("template_http"):
                p["http_template"] = port["template_http"]

            # Persistence
            persist = port.get("persistence", {})
            if persist.get("cookie"):
                tpl = tpls.get(f"persist-cookie:{persist['cookie']}", {})
                p["persistence"] = {"type": "cookie", "name": persist["cookie"], "expire": tpl.get("expire", 0)}
            elif persist.get("source_ip"):
                p["persistence"] = {"type": "source-ip", "name": persist["source_ip"]}

            # Service group with full member detail (including IPs)
            sg = port.get("service_group")
            if sg:
                p["pool"] = {
                    "selection": "static",
                    "name": sg.get("name", ""),
                    "lb_method": sg.get("lb_method", ""),
                    "health_check": sg.get("health_check", ""),
                    "members": sg.get("members", []),
                }

            # aFlex pools
            via_aflex = port.get("service_groups_via_aflex", [])
            if via_aflex:
                p["pool_selection"] = "aflex"
                p["aflex_pools"] = []
                for entry in via_aflex:
                    p["aflex_pools"].append({
                        "source_aflex": entry.get("source_aflex", ""),
                        "condition": entry.get("condition", ""),
                        "name": entry.get("name", ""),
                        "lb_method": entry.get("lb_method", ""),
                        "health_check": entry.get("health_check", ""),
                        "members": entry.get("members", []),
                    })

            # aFlex script names
            if port.get("aflex_scripts"):
                p["aflex_scripts"] = port["aflex_scripts"]

            ports_out.append(p)

        vips.append({
            "vs_name": r.get("virtual_server", ""),
            "ip": r.get("ip_address", ""),
            "partition": r.get("partition", ""),
            "status": r.get("status", ""),
            "description": r.get("description", ""),
            "vrid": r.get("vrid", 0),
            "template_policy": r.get("template_policy", ""),
            "ports": ports_out,
            "aflex_texts": r.get("aflex_texts", {}),
        })

    # Build IP registry — all IPs seen in the report
    ip_registry = []
    for v in vips:
        ip_registry.append({"ip": v["ip"], "type": "VIP", "name": v["vs_name"], "partition": v["partition"]})
        for p in v["ports"]:
            pool = p.get("pool")
            if pool:
                for m in pool.get("members", []):
                    if m.get("ip_address"):
                        ip_registry.append({"ip": m["ip_address"], "type": "server", "name": m.get("server_name", ""), "port": m.get("port", ""), "service_group": pool.get("name", "")})
            for ap in p.get("aflex_pools", []):
                for m in ap.get("members", []):
                    if m.get("ip_address"):
                        ip_registry.append({"ip": m["ip_address"], "type": "server", "name": m.get("server_name", ""), "port": m.get("port", ""), "service_group": ap.get("name", "")})

    # Deduplicate by IP
    seen = set()
    unique_ips = []
    for entry in ip_registry:
        if entry["ip"] not in seen:
            seen.add(entry["ip"])
            unique_ips.append(entry)

    return {
        "title": f"VIP Documentation — {hostname or host}",
        "host": host,
        "hostname": hostname,
        "acos_version": acos_version,
        "vips": vips,
        "ip_registry": unique_ips,
    }


def main():
    ap = argparse.ArgumentParser(description="Generate full VIP report from IP address(es)")
    ap.add_argument("ip", nargs="+", help="VIP IP address(es) to look up")
    ap.add_argument("--json", action="store_true", help="Output raw JSON")
    ap.add_argument("--html", help="Output HTML doc report to this path")
    ap.add_argument("--aflex-dir", default="aflex", help="Directory with aFlex scripts (default: aflex)")
    args = ap.parse_args()

    client = A10Client()
    client.authenticate()
    reports = []
    try:
        version = client.get("version/oper").get("version", {}).get("oper", {})
        vip_index = build_vip_index(client)
        for ip in args.ip:
            if ip not in vip_index:
                print(f"VIP {ip} not found in any partition.", file=sys.stderr)
                continue
            partition, vs_name = vip_index[ip]
            client.set_partition(partition)
            vs_raw = client.get(f"slb/virtual-server/{vs_name}").get("virtual-server", {})
            if not vs_raw:
                print(f"VIP {vs_name} returned empty.", file=sys.stderr)
                continue
            print(f"Found: {vs_name} in partition {partition}", file=sys.stderr)
            report = build_report(client, partition, vs_raw, aflex_dir=args.aflex_dir)
            reports.append(report)
    finally:
        client.logoff()

    if not reports:
        print("No VIPs found.", file=sys.stderr)
        sys.exit(1)

    if args.html:
        from html_report import render_doc_report
        doc_data = build_doc_data(reports, host=client.host, hostname=version.get("hostname", ""), acos_version=version.get("sw-version", ""))
        render_doc_report(doc_data, args.html)
        print(f"HTML report: {args.html}", file=sys.stderr)
    elif args.json:
        print(json.dumps(reports if len(reports) > 1 else reports[0], indent=2))
    else:
        for i, report in enumerate(reports):
            if i > 0:
                print("\n" + "=" * 60 + "\n")
            print(format_report(report))


if __name__ == "__main__":
    main()
