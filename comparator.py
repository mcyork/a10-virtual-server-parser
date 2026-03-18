"""Compare normalized VIP fingerprints across sites.

Classifies each field as MATCH, DRIFT, COSMETIC, MISSING, or WARNING.
"""


def compare_vip_group(site_fingerprints):
    """Compare a VIP across multiple sites.

    Args:
        site_fingerprints: dict of {site_name: normalized_fingerprint}

    Returns:
        dict with comparison results per port per field.
    """
    sites = list(site_fingerprints.keys())
    if len(sites) < 2:
        return {"error": "Need at least 2 sites to compare"}

    # Check for errors
    errors = {s: fp for s, fp in site_fingerprints.items() if "error" in fp}
    if errors:
        return {
            "status": "MISSING",
            "errors": {s: fp["error"] for s, fp in errors.items()},
            "found_on": [s for s in sites if s not in errors],
        }

    # Get all port keys across all sites
    all_ports = set()
    for fp in site_fingerprints.values():
        for port in fp.get("ports", []):
            all_ports.add((port["port"], port["protocol"]))

    result = {
        "sites": sites,
        "cosmetic": {},
        "ports": [],
        "summary": {"match": 0, "drift": 0, "missing": 0, "warning": 0},
    }

    # Cosmetic: VS names
    vs_names = {s: fp.get("vs_name", "") for s, fp in site_fingerprints.items()}
    if len(set(vs_names.values())) > 1:
        result["cosmetic"]["vs_name"] = vs_names

    # Compare each port
    for port_num, protocol in sorted(all_ports):
        port_fps = {}
        for site, fp in site_fingerprints.items():
            for p in fp.get("ports", []):
                if p["port"] == port_num and p["protocol"] == protocol:
                    port_fps[site] = p
                    break

        # Port missing on some sites
        if len(port_fps) < len(sites):
            missing_sites = [s for s in sites if s not in port_fps]
            result["ports"].append({
                "port": port_num,
                "protocol": protocol,
                "status": "MISSING",
                "missing_on": missing_sites,
                "present_on": list(port_fps.keys()),
                "fields": {},
            })
            result["summary"]["missing"] += 1
            continue

        # Compare fields across sites
        port_result = {
            "port": port_num,
            "protocol": protocol,
            "status": "MATCH",
            "fields": {},
        }

        fields_to_compare = [
            ("client_ssl", _compare_client_ssl),
            ("server_ssl", _compare_server_ssl),
            ("http", _compare_dict),
            ("persistence", _compare_dict),
            ("pool", _compare_pool),
            ("aflex_pools", _compare_aflex_pools),
            ("aflex_hashes", _compare_aflex_hashes),
        ]

        for field_name, compare_fn in fields_to_compare:
            values = {s: p.get(field_name) for s, p in port_fps.items()}
            field_result = compare_fn(values)
            if field_result:
                port_result["fields"][field_name] = field_result
                if field_result["status"] == "DRIFT":
                    port_result["status"] = "DRIFT"
                elif field_result["status"] == "WARNING" and port_result["status"] == "MATCH":
                    port_result["status"] = "WARNING"

        if port_result["status"] == "DRIFT":
            result["summary"]["drift"] += 1
        elif port_result["status"] == "WARNING":
            result["summary"]["warning"] += 1
        else:
            result["summary"]["match"] += 1

        result["ports"].append(port_result)

    return result


def _compare_dict(values):
    """Compare arbitrary dicts across sites."""
    non_none = {s: v for s, v in values.items() if v is not None}
    if not non_none:
        return None
    if len(non_none) < len(values):
        return {"status": "DRIFT", "reason": "present on some sites only", "values": values}
    unique = set(str(v) for v in non_none.values())
    if len(unique) == 1:
        return {"status": "MATCH"}
    return {"status": "DRIFT", "values": values}


def _compare_client_ssl(values):
    """Compare client SSL config across sites."""
    non_none = {s: v for s, v in values.items() if v is not None}
    if not non_none:
        return None
    if len(non_none) < len(values):
        return {"status": "DRIFT", "reason": "client-ssl missing on some sites", "values": values}

    drifts = []
    for field in ["tls_min", "tls_max", "cipher_template", "cert_cn", "cert_issuer"]:
        unique = set(str(v.get(field, "")) for v in non_none.values())
        if len(unique) > 1:
            drifts.append({"field": field, "values": {s: v.get(field) for s, v in non_none.items()}})

    # Cert expiry — compare days
    expiry_days = {s: v.get("cert_expiry_days") for s, v in non_none.items()}
    valid_days = {s: d for s, d in expiry_days.items() if d is not None}
    if len(valid_days) >= 2:
        min_d = min(valid_days.values())
        max_d = max(valid_days.values())
        if max_d - min_d > 30:
            drifts.append({"field": "cert_expiry_days", "values": expiry_days, "reason": f"delta {max_d - min_d} days"})

    if drifts:
        return {"status": "DRIFT", "drifts": drifts}
    return {"status": "MATCH"}


def _compare_server_ssl(values):
    """Compare server SSL config across sites."""
    non_none = {s: v for s, v in values.items() if v is not None}
    if not non_none:
        return None
    if len(non_none) < len(values):
        return {"status": "DRIFT", "reason": "server-ssl missing on some sites", "values": values}

    drifts = []
    for field in ["tls_min", "tls_max", "cipher_template", "dh", "ec", "ca_trust", "cert_error"]:
        unique = set(str(v.get(field, "")) for v in non_none.values())
        if len(unique) > 1:
            drifts.append({"field": field, "values": {s: v.get(field) for s, v in non_none.items()}})

    if drifts:
        return {"status": "DRIFT", "drifts": drifts}
    return {"status": "MATCH"}


def _compare_pool(values):
    """Compare pool/service-group config across sites."""
    non_none = {s: v for s, v in values.items() if v is not None}
    if not non_none:
        return None
    if len(non_none) < len(values):
        return {"status": "DRIFT", "reason": "service-group missing on some sites", "values": values}

    drifts = []
    for field in ["lb_method", "backend_count", "backend_ports", "backend_weights"]:
        unique = set(str(v.get(field, "")) for v in non_none.values())
        if len(unique) > 1:
            drifts.append({"field": field, "values": {s: v.get(field) for s, v in non_none.items()}})

    if drifts:
        return {"status": "DRIFT", "drifts": drifts}
    return {"status": "MATCH"}


def _compare_aflex_pools(values):
    """Compare aFlex pool routing across sites."""
    non_none = {s: v for s, v in values.items() if v is not None}
    if not non_none:
        return None
    unique = set(str(sorted(v, key=str)) for v in non_none.values())
    if len(unique) == 1:
        return {"status": "MATCH"}
    return {"status": "DRIFT", "values": values}


def _compare_aflex_hashes(values):
    """Compare aFlex script hashes. Different hash = WARNING (may be drift)."""
    non_none = {s: v for s, v in values.items() if v is not None}
    if not non_none:
        return None
    # Flatten all hashes per site into a comparable string
    flat = {s: str(sorted(v.items())) for s, v in non_none.items()}
    unique = set(flat.values())
    if len(unique) == 1:
        return {"status": "MATCH"}
    return {"status": "WARNING", "reason": "aFlex script text differs across sites", "values": values}
