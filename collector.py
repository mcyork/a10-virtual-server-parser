"""Collect full VIP data from one or more A10 sites.

Supports live aXAPI and offline rich dump files.
"""

import json
import os
from datetime import datetime
from a10_client import A10Client
from models import VirtualServer
from tracer import Tracer


def collect_site_live(host, username, password, vips, aflex_dir=None):
    """Collect VIP data from a live A10 via aXAPI.

    Performance: scans partitions to build IP→partition index (lightweight),
    then fetches only the specific VIPs requested (targeted).
    Handles 100+ VIPs per partition without loading everything into memory.
    """
    client = A10Client(host=host, username=username, password=password)
    client.authenticate()
    try:
        version = client.get("version/oper").get("version", {}).get("oper", {})
        partitions = ["shared"] + client.get_partitions()
        wanted = set(vips)

        # Index pass: scan partitions, only keep IP→(partition, vs_name) for wanted VIPs
        vip_index = {}
        for part in partitions:
            client.set_partition(part)
            data = client.get("slb/virtual-server")
            for vs_raw in data.get("virtual-server-list", []):
                ip = vs_raw.get("ip-address") or vs_raw.get("ipv6-address", "")
                if ip in wanted:
                    vip_index[ip] = (part, vs_raw.get("name", ""))
            # Let the full response be GC'd — we only kept name+partition
            del data
            if wanted.issubset(vip_index.keys()):
                break  # found all wanted VIPs, stop scanning

        site_data = {
            "host": host,
            "acos_version": version.get("sw-version", ""),
            "hostname": version.get("hostname", ""),
            "vips": {},
        }
        for vip_ip in vips:
            if vip_ip in vip_index:
                part, vs_name = vip_index[vip_ip]
                client.set_partition(part)
                # Targeted fetch: only this specific VS
                vs_data = client.get(f"slb/virtual-server/{vs_name}")
                vs_raw = vs_data.get("virtual-server", {})
                if vs_raw:
                    site_data["vips"][vip_ip] = collect_vip_detail(client, part, vs_raw, aflex_dir)
                else:
                    site_data["vips"][vip_ip] = {"error": f"VIP {vs_name} returned empty"}
            else:
                site_data["vips"][vip_ip] = {"error": f"VIP {vip_ip} not found in any partition"}
        return site_data
    finally:
        client.logoff()


def collect_vip_detail(client, partition, vs_raw, aflex_dir=None):
    """Build full detail for a found VIP."""
    tracer = Tracer(client=client, aflex_dir=aflex_dir)
    vs = VirtualServer.from_axapi(vs_raw)
    trace = tracer.trace(vs)

    # Collect template details
    templates = {}
    cert_meta = {}

    # Get cert oper for this partition
    try:
        cert_oper = client.get("slb/ssl-cert/oper").get("ssl-cert", {}).get("oper", {}).get("ssl-certs", [])
        for c in cert_oper:
            if c.get("type") in ("certificate", "certificate/key"):
                cert_meta[c["name"]] = {
                    "cn": c.get("common-name", ""),
                    "issuer": c.get("issuer", ""),
                    "subject": c.get("subject", ""),
                    "notafter": c.get("notafter", ""),
                    "notbefore": c.get("notbefore", ""),
                    "serial": c.get("serial", ""),
                    "status": c.get("status", ""),
                }
    except Exception:
        pass

    # Fetch referenced templates
    for port in vs_raw.get("port-list", []):
        for tpl_field, endpoint_prefix, key in [
            ("template-client-ssl", "slb/template/client-ssl", "client-ssl"),
            ("template-server-ssl", "slb/template/server-ssl", "server-ssl"),
            ("template-http", "slb/template/http", "http"),
        ]:
            name = port.get(tpl_field, "")
            if name and name not in templates:
                try:
                    templates[name] = client.get(f"{endpoint_prefix}/{name}").get(key, {})
                except Exception:
                    pass

        for tpl_field, endpoint_prefix, key in [
            ("template-persist-cookie", "slb/template/persist/cookie", "cookie"),
            ("template-persist-source-ip", "slb/template/persist/source-ip", "source-ip"),
        ]:
            name = port.get(tpl_field, "")
            if name and name not in templates:
                try:
                    templates[name] = client.get(f"{endpoint_prefix}/{name}").get(key, {})
                except Exception:
                    pass

    # Fetch cipher templates referenced by client-ssl or server-ssl
    for tpl_data in list(templates.values()):
        cipher_name = tpl_data.get("template-cipher") or tpl_data.get("cipher-template")
        if cipher_name and cipher_name not in templates:
            try:
                templates[cipher_name] = client.get(f"slb/template/cipher/{cipher_name}").get("cipher", {})
            except Exception:
                pass

    # aFlex text
    aflex_texts = {}
    for port in vs_raw.get("port-list", []):
        for script in port.get("aflex-scripts", []):
            name = script.get("aflex", "")
            if name and name not in aflex_texts:
                try:
                    aflex_texts[name] = client.get_raw(f"file/aflex/{name}")
                except Exception:
                    if aflex_dir:
                        for ext in ("", ".txt", ".aflex", ".tcl"):
                            path = os.path.join(aflex_dir, f"{name}{ext}")
                            if os.path.isfile(path):
                                with open(path) as f:
                                    aflex_texts[name] = f.read()
                                break

    return {
        "partition": partition,
        "vs_name": vs.name,
        "trace": trace,
        "templates": templates,
        "cert_meta": cert_meta,
        "aflex_texts": aflex_texts,
    }


def collect_site_offline(dump_path, vips, aflex_dir=None):
    """Collect VIP data from an offline rich dump file."""
    with open(dump_path) as f:
        dump = json.load(f)

    site_data = {
        "host": dump.get("device", {}).get("host", dump_path),
        "acos_version": dump.get("device", {}).get("acos_version", ""),
        "hostname": dump.get("device", {}).get("hostname", ""),
        "vips": {},
    }

    for vip_ip in vips:
        vip_data = find_vip_in_dump(dump, vip_ip, aflex_dir)
        site_data["vips"][vip_ip] = vip_data

    return site_data


def find_vip_in_dump(dump, ip, aflex_dir=None):
    """Find a VIP in a dump file and build detail from stored data."""
    for part_data in dump.get("partitions", []):
        partition = part_data["partition"]
        for vs_raw in part_data.get("virtual-server-list", []):
            if vs_raw.get("ip-address") == ip or vs_raw.get("ipv6-address") == ip:
                # Build tracer from partition data
                tracer = Tracer(
                    service_groups=part_data.get("service-group-list", []),
                    servers=part_data.get("server-list", []),
                    ssl_templates=part_data.get("client-ssl-list", []),
                    aflex_dir=aflex_dir,
                    aflex_scripts=part_data.get("aflex-texts", {}),
                )
                vs = VirtualServer.from_axapi(vs_raw)
                trace = tracer.trace(vs)

                # Build template dict
                templates = {}
                for tpl_list_key in ["client-ssl-list", "server-ssl-list", "http-list", "source-ip-list", "cookie-list", "cipher-list"]:
                    for tpl in part_data.get(tpl_list_key, []):
                        templates[tpl.get("name", "")] = tpl

                # Cert metadata
                cert_meta = {}
                for c in part_data.get("cert-oper", []):
                    if c.get("type") in ("certificate", "certificate/key"):
                        cert_meta[c["name"]] = {
                            "cn": c.get("common-name", ""),
                            "issuer": c.get("issuer", ""),
                            "notafter": c.get("notafter", ""),
                        }

                return {
                    "partition": partition,
                    "vs_name": vs.name,
                    "trace": trace,
                    "templates": templates,
                    "cert_meta": cert_meta,
                    "aflex_texts": part_data.get("aflex-texts", {}),
                }

    return {"error": f"VIP {ip} not found in dump"}
