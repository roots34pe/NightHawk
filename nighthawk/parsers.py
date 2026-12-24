from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import Any


class ParseError(ValueError):
    """Raised when tool output cannot be parsed."""


def parse_nmap_xml(content: str) -> dict[str, Any]:
    try:
        root = ET.fromstring(content)
    except ET.ParseError as exc:
        raise ParseError(f"Invalid Nmap XML: {exc}") from exc
    if root.tag != "nmaprun":
        raise ParseError("Expected an Nmap <nmaprun> document.")

    hosts: list[dict[str, Any]] = []
    for host in root.findall("host"):
        status_node = host.find("status")
        status = status_node.get("state", "unknown") if status_node is not None else "unknown"
        addresses = [
            item.get("addr", "")
            for item in host.findall("address")
            if item.get("addrtype") in {"ipv4", "ipv6"}
        ]
        hostnames = [
            item.get("name", "")
            for item in host.findall("./hostnames/hostname")
            if item.get("name")
        ]
        ports: list[dict[str, Any]] = []
        for port in host.findall("./ports/port"):
            state_node = port.find("state")
            service_node = port.find("service")
            if state_node is None or state_node.get("state") != "open":
                continue
            ports.append({
                "protocol": port.get("protocol", ""),
                "port": int(port.get("portid", "0")),
                "service": service_node.get("name", "") if service_node is not None else "",
                "product": service_node.get("product", "") if service_node is not None else "",
                "version": service_node.get("version", "") if service_node is not None else "",
                "tunnel": service_node.get("tunnel", "") if service_node is not None else "",
            })
        hosts.append({
            "status": status,
            "addresses": addresses,
            "hostnames": hostnames,
            "open_ports": ports,
        })
    return {
        "scanner": "nmap",
        "hosts": hosts,
        "open_port_count": sum(len(item["open_ports"]) for item in hosts),
    }


def parse_http_headers(content: str) -> dict[str, Any]:
    lines = content.replace("\r\n", "\n").split("\n")
    status = ""
    headers: dict[str, str] = {}
    for line in lines:
        if line.startswith("HTTP/"):
            status = line.strip()
            headers = {}
            continue
        if not line or ":" not in line:
            continue
        name, value = line.split(":", 1)
        normalized = name.strip().lower()
        if normalized in {"set-cookie", "authorization", "proxy-authorization"}:
            headers[normalized] = "[redacted]"
        elif normalized:
            headers[normalized] = value.strip()[:500]
    return {"status_line": status, "headers": headers}
