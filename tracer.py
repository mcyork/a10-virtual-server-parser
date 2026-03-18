"""Trace a virtual-server's full dependency tree via aXAPI or offline JSON."""

import os
from models import VirtualServer, PortBinding, ServiceGroup, RealServer, SSLTemplate
from aflex_hints import parse_aflex_hints, parse_aflex_file


class Tracer:
    """Walks virtual-server -> ports -> service-groups -> members -> servers.

    Works in two modes:
      - Live: pass an A10Client, fetches each dependency on demand
      - Offline: pass pre-loaded dicts for service_groups, servers, ssl_templates

    aFlex pool resolution:
      - aflex_dir: local directory of .txt/.aflex files (filename = script name)
      - aflex_scripts: dict of {name: script_text} for inline/offline use
      - Live: fetches via aXAPI /axapi/v3/file/aflex/{name}
    """

    def __init__(self, client=None, service_groups=None, servers=None, ssl_templates=None,
                 aflex_dir=None, aflex_scripts=None):
        self.client = client
        self._sg_cache = {}
        self._server_cache = {}
        self._ssl_cache = {}
        self._aflex_cache = {}
        self.aflex_dir = aflex_dir
        if service_groups:
            for sg in service_groups:
                self._sg_cache[sg.get("name", "")] = sg
        if servers:
            for s in servers:
                self._server_cache[s.get("name", "")] = s
        if ssl_templates:
            for t in ssl_templates:
                self._ssl_cache[t.get("name", "")] = t
        if aflex_scripts:
            for name, text in aflex_scripts.items():
                self._aflex_cache[name] = text

    def _fetch_service_group(self, name: str) -> dict:
        if name in self._sg_cache:
            return self._sg_cache[name]
        if self.client:
            data = self.client.get(f"slb/service-group/{name}")
            raw = data.get("service-group", {})
            self._sg_cache[name] = raw
            return raw
        return {}

    def _fetch_server(self, name: str) -> dict:
        if name in self._server_cache:
            return self._server_cache[name]
        if self.client:
            data = self.client.get(f"slb/server/{name}")
            raw = data.get("server", {})
            self._server_cache[name] = raw
            return raw
        return {}

    def _fetch_ssl_template(self, name: str) -> dict:
        if name in self._ssl_cache:
            return self._ssl_cache[name]
        if self.client:
            data = self.client.get(f"slb/template/client-ssl/{name}")
            raw = data.get("client-ssl", {})
            self._ssl_cache[name] = raw
            return raw
        return {}

    def resolve_service_group(self, name: str) -> ServiceGroup:
        raw = self._fetch_service_group(name)
        if not raw:
            return ServiceGroup(name=name)
        sg = ServiceGroup.from_axapi(raw)
        for member in raw.get("member-list", []):
            member_name = member.get("name", "")
            member_port = member.get("port", 0)
            server_raw = self._fetch_server(member_name)
            rs = RealServer.from_axapi(server_raw, port=member_port, protocol=sg.protocol) if server_raw else RealServer(name=member_name, port=member_port)
            sg.members.append(rs)
        return sg

    def _get_aflex_text(self, name: str) -> str:
        """Get aFlex script text by name. Checks cache, dir, then aXAPI."""
        if name in self._aflex_cache:
            return self._aflex_cache[name]
        if self.aflex_dir:
            for ext in ("", ".txt", ".aflex", ".tcl"):
                path = os.path.join(self.aflex_dir, f"{name}{ext}")
                if os.path.isfile(path):
                    with open(path) as f:
                        text = f.read()
                    self._aflex_cache[name] = text
                    return text
        if self.client:
            try:
                data = self.client.get(f"file/aflex/{name}")
                text = data.get("aflex", {}).get("file-content", "")
                self._aflex_cache[name] = text
                return text
            except Exception:
                pass
        return ""

    def resolve_aflex_pools(self, script_names: list) -> list[dict]:
        """Resolve @pool hints from a list of aFlex script names.

        Returns list of {"script": name, "pools": [{"pool": ..., "condition": ...}]}.
        Unresolved scripts (no text found or no hints) still appear with empty pools.
        """
        results = []
        for name in script_names:
            text = self._get_aflex_text(name)
            hints = parse_aflex_hints(text) if text else []
            results.append({"script": name, "pools": hints})
        return results

    def resolve_ssl_template(self, name: str) -> SSLTemplate:
        raw = self._fetch_ssl_template(name)
        if not raw:
            return SSLTemplate(name=name)
        return SSLTemplate.from_axapi(raw)

    def _sg_to_dict(self, sg: ServiceGroup) -> dict:
        return {
            "name": sg.name,
            "protocol": sg.protocol,
            "lb_method": sg.lb_method,
            "health_check": sg.health_check,
            "members": [
                {
                    "server_name": m.name,
                    "ip_address": m.ip_address or m.ipv6_address,
                    "port": m.port,
                    "weight": m.weight,
                    "action": m.action,
                }
                for m in sg.members
            ],
        }

    def trace(self, vs: VirtualServer) -> dict:
        """Trace full dependency tree for a virtual server. Returns a rich dict."""
        result = {
            "virtual_server": vs.name,
            "ip_address": vs.ip_address or vs.ipv6_address,
            "status": vs.status,
            "description": vs.description,
            "vrid": vs.vrid,
            "template_policy": vs.template_policy,
            "ports": [],
        }
        for port in vs.ports:
            port_info = {
                "port_number": port.port_number,
                "protocol": port.protocol,
                "action": port.action,
                "aflex_scripts": port.aflex_scripts,
                "persistence": {},
                "service_group": None,
                "ssl": {},
                "acl_id_list": port.acl_id_list,
            }
            # Persistence
            if port.template_persist_source_ip:
                port_info["persistence"]["source_ip"] = port.template_persist_source_ip
            if port.template_persist_cookie:
                port_info["persistence"]["cookie"] = port.template_persist_cookie
            # SSL templates
            if port.template_client_ssl:
                tpl = self.resolve_ssl_template(port.template_client_ssl)
                port_info["ssl"]["client"] = {"name": tpl.name, "cert": tpl.cert, "key": tpl.key, "chain": tpl.chain_cert}
            if port.template_server_ssl:
                port_info["ssl"]["server"] = port.template_server_ssl
            if port.template_http:
                port_info["template_http"] = port.template_http
            # Service group -> members -> servers
            if port.service_group:
                sg = self.resolve_service_group(port.service_group)
                port_info["service_group"] = self._sg_to_dict(sg)

            # aFlex pool hints — resolve when no static service-group, or always for visibility
            if port.aflex_scripts:
                aflex_results = self.resolve_aflex_pools(port.aflex_scripts)
                port_info["aflex_pools"] = aflex_results
                # If no static service-group, trace pools discovered via hints
                if not port.service_group:
                    port_info["service_groups_via_aflex"] = []
                    for ar in aflex_results:
                        for hint in ar["pools"]:
                            sg = self.resolve_service_group(hint["pool"])
                            port_info["service_groups_via_aflex"].append({
                                "source_aflex": ar["script"],
                                "condition": hint["condition"],
                                **self._sg_to_dict(sg),
                            })

            result["ports"].append(port_info)
        return result
