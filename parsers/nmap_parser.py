"""
nmap_parser.py — Parse nmap output (stdin pipe OR file)
Supports: normal (-oN), XML (-oX), and grepable (-oG) formats
"""

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import List, Optional


@dataclass
class NmapPort:
    port: int
    protocol: str
    state: str
    service: str
    version: str = ""
    extra_info: str = ""
    scripts: dict = field(default_factory=dict)


@dataclass
class NmapHost:
    ip: str
    hostname: str = ""
    status: str = ""
    os_guess: str = ""
    ports: List[NmapPort] = field(default_factory=list)


@dataclass
class NmapReport:
    tool: str = "nmap"
    command: str = ""
    scan_date: str = ""
    hosts: List[NmapHost] = field(default_factory=list)
    raw_findings: List[dict] = field(default_factory=list)

    def summary(self) -> dict:
        open_ports = sum(len([p for p in h.ports if p.state == "open"]) for h in self.hosts)
        return {
            "hosts_scanned": len(self.hosts),
            "open_ports": open_ports,
            "services": list({p.service for h in self.hosts for p in h.ports if p.service}),
        }


class NmapParser:
    """Auto-detects nmap output format and parses accordingly."""

    def parse(self, content: str) -> NmapReport:
        content = content.strip()
        if content.startswith("<?xml") or content.startswith("<nmaprun"):
            return self._parse_xml(content)
        elif "# Nmap" in content and "Status:" in content:
            return self._parse_grepable(content)
        else:
            return self._parse_normal(content)

    # ── XML format ──────────────────────────────────────────────────────────
    def _parse_xml(self, content: str) -> NmapReport:
        report = NmapReport()
        try:
            root = ET.fromstring(content)
            report.command = root.attrib.get("args", "")
            report.scan_date = root.attrib.get("startstr", "")

            for host_el in root.findall("host"):
                host = NmapHost(ip="")
                addr_el = host_el.find("address[@addrtype='ipv4']")
                if addr_el is None:
                    addr_el = host_el.find("address")
                if addr_el is not None:
                    host.ip = addr_el.attrib.get("addr", "")

                hostname_el = host_el.find(".//hostname")
                if hostname_el is not None:
                    host.hostname = hostname_el.attrib.get("name", "")

                status_el = host_el.find("status")
                if status_el is not None:
                    host.status = status_el.attrib.get("state", "")

                os_el = host_el.find(".//osmatch")
                if os_el is not None:
                    host.os_guess = os_el.attrib.get("name", "")

                for port_el in host_el.findall(".//port"):
                    state_el = port_el.find("state")
                    svc_el = port_el.find("service")
                    port = NmapPort(
                        port=int(port_el.attrib.get("portid", 0)),
                        protocol=port_el.attrib.get("protocol", "tcp"),
                        state=state_el.attrib.get("state", "") if state_el is not None else "",
                        service=svc_el.attrib.get("name", "") if svc_el is not None else "",
                        version=(
                            f"{svc_el.attrib.get('product','')} {svc_el.attrib.get('version','')}".strip()
                            if svc_el is not None else ""
                        ),
                    )
                    for script_el in port_el.findall("script"):
                        port.scripts[script_el.attrib.get("id", "")] = script_el.attrib.get("output", "")
                    host.ports.append(port)

                if host.ip:
                    report.hosts.append(host)
                    report.raw_findings.append(self._host_to_finding(host))
        except ET.ParseError as e:
            report.raw_findings.append({"error": f"XML parse error: {e}"})
        return report

    # ── Normal text format ────────────────────────────────────────────────
    def _parse_normal(self, content: str) -> NmapReport:
        report = NmapReport()
        current_host: Optional[NmapHost] = None
        cmd_match = re.search(r"Nmap scan report for (.+)", content)
        date_match = re.search(r"Starting Nmap.+at (.+)", content)
        if date_match:
            report.scan_date = date_match.group(1).strip()

        for line in content.splitlines():
            line = line.strip()

            host_match = re.match(r"Nmap scan report for (.+)", line)
            if host_match:
                if current_host:
                    report.hosts.append(current_host)
                    report.raw_findings.append(self._host_to_finding(current_host))
                raw = host_match.group(1)
                ip_match = re.search(r"\((.+)\)", raw)
                if ip_match:
                    current_host = NmapHost(ip=ip_match.group(1), hostname=raw.split("(")[0].strip())
                else:
                    current_host = NmapHost(ip=raw.strip())
                continue

            if current_host is None:
                continue

            status_match = re.match(r"Host is (.+)\.", line)
            if status_match:
                current_host.status = status_match.group(1)

            port_match = re.match(r"(\d+)/(tcp|udp)\s+(\S+)\s+(\S+)\s*(.*)", line)
            if port_match:
                port = NmapPort(
                    port=int(port_match.group(1)),
                    protocol=port_match.group(2),
                    state=port_match.group(3),
                    service=port_match.group(4),
                    version=port_match.group(5).strip(),
                )
                current_host.ports.append(port)

            os_match = re.match(r"OS details: (.+)", line)
            if os_match:
                current_host.os_guess = os_match.group(1)

        if current_host:
            report.hosts.append(current_host)
            report.raw_findings.append(self._host_to_finding(current_host))

        return report

    # ── Grepable format ───────────────────────────────────────────────────
    def _parse_grepable(self, content: str) -> NmapReport:
        report = NmapReport()
        for line in content.splitlines():
            if line.startswith("#") or not line.strip():
                continue
            host = NmapHost(ip="")
            ip_match = re.search(r"Host: (\S+)\s+\(([^)]*)\)", line)
            if ip_match:
                host.ip = ip_match.group(1)
                host.hostname = ip_match.group(2)

            ports_match = re.search(r"Ports: (.+?)(?:\t|$)", line)
            if ports_match:
                for p in ports_match.group(1).split(","):
                    parts = p.strip().split("/")
                    if len(parts) >= 5:
                        host.ports.append(NmapPort(
                            port=int(parts[0]) if parts[0].isdigit() else 0,
                            protocol=parts[2],
                            state=parts[1],
                            service=parts[4],
                        ))

            if host.ip:
                report.hosts.append(host)
                report.raw_findings.append(self._host_to_finding(host))
        return report

    def _host_to_finding(self, host: NmapHost) -> dict:
        open_ports = [p for p in host.ports if p.state == "open"]

        # Risk-based severity from port numbers
        severity = "Info"
        risky_medium = {21, 23, 25, 110, 143, 8080, 8443, 8888}
        risky_high   = {445, 139, 3389, 5900, 5985, 5986, 4444, 1433, 1521}
        if any(p.port in risky_medium for p in open_ports):
            severity = "Medium"
        if any(p.port in risky_high   for p in open_ports):
            severity = "High"

        # Human-readable port summary for description
        port_lines = []
        for p in open_ports:
            ver = f"  ({p.version})" if p.version else ""
            port_lines.append(f"{p.port}/{p.protocol}  {p.service}{ver}")
        port_summary = "\n".join(port_lines) if port_lines else "No open ports detected"

        display_host = host.hostname if host.hostname else host.ip
        os_line = f"\nOS: {host.os_guess}" if host.os_guess else ""

        return {
            "tool":          "nmap",
            "host":          host.ip,
            "affected_host": host.ip,
            "affected_url":  "",
            "hostname":      host.hostname,
            "os":            host.os_guess,
            "open_ports":    [
                {
                    "port":     p.port,
                    "protocol": p.protocol,
                    "service":  p.service,
                    "version":  p.version,
                    "state":    p.state,
                    "scripts":  p.scripts,
                }
                for p in open_ports
            ],
            "severity": severity,
            "title":    f"Open Ports — {display_host} ({host.ip})" if host.hostname else f"Open Ports — {host.ip}",
            "description": (
                f"Host {display_host} has {len(open_ports)} open port(s) detected.{os_line}\n\n"
                f"{port_summary}"
            ),
            "recommendation": (
                "Review all open ports and disable any services not required for the host's function. "
                "Ensure firewall rules restrict access to sensitive ports (RDP, SMB, databases) to "
                "authorised source IPs only. Apply vendor patches to all detected service versions."
            ),
            "raw_data": {
                "host":       host.ip,
                "hostname":   host.hostname,
                "os":         host.os_guess,
                "open_ports": [
                    {
                        "port":     p.port,
                        "protocol": p.protocol,
                        "service":  p.service,
                        "version":  p.version,
                        "state":    p.state,
                    }
                    for p in open_ports
                ],
                "scripts": {str(p.port): p.scripts for p in open_ports if p.scripts},
            },
            "scripts": {p.port: p.scripts for p in open_ports if p.scripts},
        }
