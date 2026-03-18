"""Human-readable tree output for traced virtual-server data."""


def _format_sg(lines: list, sg: dict, indent: int = 4):
    """Append service-group + member lines."""
    pad = " " * indent
    hc = f" health={sg['health_check']}" if sg.get("health_check") else ""
    lines.append(f"{pad}service-group: {sg['name']} ({sg.get('lb_method', '?')}{hc})")
    for m in sg.get("members", []):
        ip = m.get("ip_address") or "no-ip"
        w = f" w={m['weight']}" if m.get("weight", 1) != 1 else ""
        lines.append(f"{pad}  {m['server_name']} ({ip}:{m['port']}){w}")


def format_trace(trace: dict) -> str:
    """Render a traced virtual-server as an indented tree."""
    lines = []
    addr = trace["ip_address"] or "no-ip"
    desc = f' — {trace["description"]}' if trace.get("description") else ""
    lines.append(f'{trace["virtual_server"]} ({addr}) [{trace["status"]}]{desc}')
    if trace.get("vrid"):
        lines.append(f"  VRID: {trace['vrid']}")
    if trace.get("template_policy"):
        lines.append(f"  Policy: {trace['template_policy']}")

    for port in trace.get("ports", []):
        lines.append(f"  port {port['port_number']}/{port['protocol']} [{port['action']}]")

        # SSL
        ssl = port.get("ssl", {})
        if ssl.get("client"):
            c = ssl["client"]
            cert_info = f"cert={c['cert']}" if c.get("cert") else "no-cert"
            lines.append(f"    SSL client: {c['name']} ({cert_info})")
        if ssl.get("server"):
            lines.append(f"    SSL server: {ssl['server']}")

        # HTTP template
        if port.get("template_http"):
            lines.append(f"    HTTP template: {port['template_http']}")

        # Persistence
        persist = port.get("persistence", {})
        if persist.get("source_ip"):
            lines.append(f"    Persist source-ip: {persist['source_ip']}")
        if persist.get("cookie"):
            lines.append(f"    Persist cookie: {persist['cookie']}")

        # aFlex
        aflex_pools = port.get("aflex_pools", [])
        if port.get("aflex_scripts"):
            names = [a if isinstance(a, str) else a for a in port["aflex_scripts"]]
            lines.append(f"    aFlex: {', '.join(names)}")

        # Service group (static binding)
        sg = port.get("service_group")
        if sg:
            _format_sg(lines, sg, indent=4)

        # Service groups resolved via aFlex @pool hints
        via_aflex = port.get("service_groups_via_aflex", [])
        if via_aflex:
            for entry in via_aflex:
                cond = f" when {entry['condition']}" if entry.get("condition") else ""
                src = entry.get("source_aflex", "")
                lines.append(f"    [via aFlex {src}{cond}]")
                _format_sg(lines, entry, indent=6)
        elif not sg and aflex_pools:
            # aFlex present but no @pool hints found
            unresolved = [a["script"] for a in aflex_pools if not a["pools"]]
            if unresolved:
                lines.append(f"    (no service-group — aFlex missing @pool hints: {', '.join(unresolved)})")
        elif not sg and not aflex_pools:
            lines.append("    (no service-group)")

    return "\n".join(lines)
