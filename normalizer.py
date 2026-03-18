"""Normalize collected VIP data into comparable fingerprints.

Strips object names. Extracts semantic configuration values only.
"""

import hashlib
from datetime import datetime


TLS_VERSION_MAP = {30: "1.0", 31: "1.0", 32: "1.2", 33: "1.3", 34: "1.3"}


def normalize_vip(collected):
    """Normalize a collected VIP into a comparable fingerprint."""
    if "error" in collected:
        return {"error": collected["error"]}

    trace = collected["trace"]
    templates = collected.get("templates", {})
    cert_meta = collected.get("cert_meta", {})
    aflex_texts = collected.get("aflex_texts", {})

    result = {
        "ip": trace.get("ip_address", ""),
        "status": trace.get("status", ""),
        "partition": collected.get("partition", ""),
        "vs_name": collected.get("vs_name", ""),  # cosmetic — kept for reference
        "ports": [],
    }

    for port in trace.get("ports", []):
        fp = normalize_port(port, templates, cert_meta, aflex_texts)
        result["ports"].append(fp)

    # Sort ports by number+protocol for consistent comparison
    result["ports"].sort(key=lambda p: (p["port"], p["protocol"]))

    return result


def normalize_port(port, templates, cert_meta, aflex_texts):
    """Normalize a single port into a comparable fingerprint."""
    fp = {
        "port": port.get("port_number", 0),
        "protocol": port.get("protocol", ""),
        "action": port.get("action", "enable"),
    }

    # Client-side SSL
    ssl_client = port.get("ssl", {}).get("client")
    if ssl_client:
        tpl_name = ssl_client.get("name", "")
        tpl = templates.get(tpl_name, {})
        cert_name = ssl_client.get("cert", "")
        cert = cert_meta.get(cert_name, {})

        fp["client_ssl"] = {
            "tls_min": TLS_VERSION_MAP.get(tpl.get("dgversion"), "?"),
            "tls_max": TLS_VERSION_MAP.get(tpl.get("version"), "?"),
            "cipher_template": _resolve_cipher_suites(tpl.get("template-cipher", ""), templates),
            "cert_cn": cert.get("cn", ""),
            "cert_issuer": cert.get("issuer", ""),
            "cert_expiry": cert.get("notafter", ""),
            "cert_expiry_days": _days_until(cert.get("notafter", "")),
        }
    else:
        fp["client_ssl"] = None

    # Server-side SSL
    ssl_server_name = port.get("ssl", {}).get("server")
    if ssl_server_name:
        tpl = templates.get(ssl_server_name, {})
        fp["server_ssl"] = {
            "tls_min": TLS_VERSION_MAP.get(tpl.get("dgversion"), "?"),
            "tls_max": TLS_VERSION_MAP.get(tpl.get("version"), "?"),
            "cipher_template": _resolve_cipher_suites(tpl.get("cipher-template", ""), templates),
            "dh": tpl.get("dh-type", ""),
            "ec": [e.get("ec") for e in tpl.get("ec-list", [])],
            "ca_trust": [c.get("ca-cert") for c in tpl.get("ca-certs", [])],
            "cert_error": [e.get("error-type") for e in tpl.get("server-certificate-error", [])],
        }
    else:
        fp["server_ssl"] = None

    # HTTP template
    http_name = port.get("template_http")
    if http_name:
        tpl = templates.get(http_name, {})
        fp["http"] = {
            "compression": bool(tpl.get("compression-enable")),
            "redirect": bool(tpl.get("redirect")),
        }
    else:
        fp["http"] = None

    # Persistence
    persist = port.get("persistence", {})
    if persist.get("cookie"):
        tpl = templates.get(persist["cookie"], {})
        fp["persistence"] = {"type": "cookie", "expire": tpl.get("expire", 0)}
    elif persist.get("source_ip"):
        fp["persistence"] = {"type": "source-ip"}
    else:
        fp["persistence"] = None

    # Service group (static)
    sg = port.get("service_group")
    if sg:
        fp["pool"] = {
            "selection": "static",
            "lb_method": sg.get("lb_method", ""),
            "health_check": sg.get("health_check", ""),
            "backend_count": len(sg.get("members", [])),
            "backend_ports": sorted(set(m.get("port", 0) for m in sg.get("members", []))),
            "backend_weights": sorted(m.get("weight", 1) for m in sg.get("members", [])),
        }
    else:
        fp["pool"] = None

    # aFlex pools
    via_aflex = port.get("service_groups_via_aflex", [])
    if via_aflex:
        fp["aflex_pools"] = []
        for entry in via_aflex:
            fp["aflex_pools"].append({
                "condition": entry.get("condition", ""),
                "lb_method": entry.get("lb_method", ""),
                "backend_count": len(entry.get("members", [])),
                "backend_ports": sorted(set(m.get("port", 0) for m in entry.get("members", []))),
            })
        fp["pool_selection"] = "aflex"
    elif not sg:
        fp["pool_selection"] = "none"
    else:
        fp["pool_selection"] = "static"

    # aFlex text hashes (for diff when @pool hints missing)
    aflex_scripts = port.get("aflex_scripts", [])
    if aflex_scripts:
        fp["aflex_hashes"] = {}
        for name in aflex_scripts:
            text = aflex_texts.get(name, "")
            if text:
                fp["aflex_hashes"][name] = hashlib.sha256(text.encode()).hexdigest()[:16]

    # Source NAT (ACL + pool) — present on licensed production boxes
    # Extracted from raw port data passed through trace
    acl_list = port.get("acl_id_list", [])
    if acl_list:
        fp["snat"] = [{"acl_id": a.get("acl-id"), "pool": a.get("acl-id-src-nat-pool", "")} for a in acl_list]

    return fp


def _resolve_cipher_suites(cipher_template_name, templates):
    """Resolve cipher template name to ordered list of suite names."""
    if not cipher_template_name:
        return []
    tpl = templates.get(cipher_template_name, {})
    cfg = tpl.get("cipher-cfg", [])
    return [c.get("cipher-suite", "") for c in sorted(cfg, key=lambda x: x.get("priority", 99))]


def _days_until(date_str):
    """Parse A10 date string and return days until expiry."""
    if not date_str:
        return None
    try:
        # Format: "Mar 18 03:58:01 2027 GMT"
        dt = datetime.strptime(date_str.replace(" GMT", ""), "%b %d %H:%M:%S %Y")
        delta = dt - datetime.utcnow()
        return max(0, delta.days)
    except Exception:
        return None
