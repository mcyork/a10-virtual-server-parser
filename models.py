"""Dataclasses for parsed A10 SLB objects."""

from dataclasses import dataclass, field, asdict


@dataclass
class RealServer:
    name: str
    ip_address: str = ""
    ipv6_address: str = ""
    action: str = "enable"
    weight: int = 1
    port: int = 0
    port_protocol: str = ""

    @classmethod
    def from_axapi(cls, raw: dict, port: int = 0, protocol: str = "") -> "RealServer":
        return cls(
            name=raw.get("name", ""),
            ip_address=raw.get("host", ""),
            ipv6_address=raw.get("server-ipv6-addr", ""),
            action=raw.get("action", "enable"),
            weight=raw.get("weight", 1),
            port=port,
            port_protocol=protocol,
        )


@dataclass
class ServiceGroup:
    name: str
    protocol: str = ""
    lb_method: str = "round-robin"
    health_check: str = ""
    members: list = field(default_factory=list)

    @classmethod
    def from_axapi(cls, raw: dict) -> "ServiceGroup":
        return cls(
            name=raw.get("name", ""),
            protocol=raw.get("protocol", ""),
            lb_method=raw.get("lc-method") or raw.get("lrprr-method") or raw.get("lb-method", "round-robin"),
            health_check=raw.get("health-check", ""),
            members=[],
        )


@dataclass
class SSLTemplate:
    name: str
    cert: str = ""
    key: str = ""
    chain_cert: str = ""
    version: int = 0

    @classmethod
    def from_axapi(cls, raw: dict) -> "SSLTemplate":
        certs = raw.get("certificate-list", [])
        cert_name = certs[0].get("cert", "") if certs else ""
        key_name = certs[0].get("key", "") if certs else ""
        chain_name = certs[0].get("chain-cert", "") if certs else ""
        return cls(
            name=raw.get("name", ""),
            cert=cert_name,
            key=key_name,
            chain_cert=chain_name,
            version=raw.get("version", 0),
        )


@dataclass
class PortBinding:
    port_number: int
    protocol: str
    service_group: str = ""
    template_client_ssl: str = ""
    template_server_ssl: str = ""
    template_http: str = ""
    template_persist_source_ip: str = ""
    template_persist_cookie: str = ""
    aflex_scripts: list = field(default_factory=list)
    action: str = "enable"
    acl_id_list: list = field(default_factory=list)

    @classmethod
    def from_axapi(cls, raw: dict) -> "PortBinding":
        return cls(
            port_number=raw.get("port-number", 0),
            protocol=raw.get("protocol", ""),
            service_group=raw.get("service-group", ""),
            template_client_ssl=raw.get("template-client-ssl", ""),
            template_server_ssl=raw.get("template-server-ssl", ""),
            template_http=raw.get("template-http", ""),
            template_persist_source_ip=raw.get("template-persist-source-ip", ""),
            template_persist_cookie=raw.get("template-persist-cookie", ""),
            aflex_scripts=[s.get("aflex", "") for s in raw.get("aflex-scripts", [])],
            action=raw.get("action", "enable"),
            acl_id_list=raw.get("acl-id-list", []),
        )


@dataclass
class VirtualServer:
    name: str
    ip_address: str = ""
    ipv6_address: str = ""
    status: str = "enable"
    description: str = ""
    vrid: int = 0
    template_policy: str = ""
    template_virtual_server: str = ""
    ports: list = field(default_factory=list)

    @classmethod
    def from_axapi(cls, raw: dict) -> "VirtualServer":
        return cls(
            name=raw.get("name", ""),
            ip_address=raw.get("ip-address", ""),
            ipv6_address=raw.get("ipv6-address", ""),
            status=raw.get("enable-disable-action", "enable"),
            description=raw.get("description", ""),
            vrid=raw.get("vrid", 0),
            template_policy=raw.get("template-policy", ""),
            template_virtual_server=raw.get("template-virtual-server", ""),
            ports=[PortBinding.from_axapi(p) for p in raw.get("port-list", [])],
        )

    def to_dict(self):
        return asdict(self)
