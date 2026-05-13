"""
nikto_parser.py — Parse Nikto output (stdout pipe OR file)
Supports: plain text, CSV (-Format csv), XML (-Format xml), JSON (-Format json)
"""

import re
import csv
import json
import io
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import List


SEVERITY_MAP = {
    "osvdb": "Medium",
    "xss": "High",
    "sql": "High",
    "injection": "High",
    "disclosure": "Medium",
    "directory": "Low",
    "default": "Low",
    "outdated": "Medium",
    "ssl": "Medium",
    "cors": "Medium",
    "header": "Low",
    "csrf": "High",
    "rce": "Critical",
    "traversal": "High",
    "upload": "High",
}


@dataclass
class NiktoFinding:
    host: str
    port: str
    method: str
    uri: str
    description: str
    osvdb: str = ""
    severity: str = "Low"


@dataclass
class NiktoReport:
    tool: str = "nikto"
    target: str = ""
    scan_date: str = ""
    findings: List[NiktoFinding] = field(default_factory=list)
    raw_findings: List[dict] = field(default_factory=list)

    def summary(self) -> dict:
        return {
            "target": self.target,
            "total_findings": len(self.findings),
            "critical": sum(1 for f in self.findings if f.severity == "Critical"),
            "high": sum(1 for f in self.findings if f.severity == "High"),
            "medium": sum(1 for f in self.findings if f.severity == "Medium"),
            "low": sum(1 for f in self.findings if f.severity == "Low"),
        }


class NiktoParser:
    """Auto-detects Nikto output format and parses accordingly."""

    def parse(self, content: str) -> NiktoReport:
        content = content.strip()
        if content.startswith("{") or content.startswith("["):
            return self._parse_json(content)
        elif content.startswith("<?xml") or "<niktoscan" in content:
            return self._parse_xml(content)
        elif content.startswith('"host"') or re.match(r'^"[^"]+","[^"]+"', content):
            return self._parse_csv(content)
        else:
            return self._parse_text(content)

    # ── Plain text ────────────────────────────────────────────────────────
    def _parse_text(self, content: str) -> NiktoReport:
        report = NiktoReport()
        target_match = re.search(r"Target IP:\s+(\S+)", content)
        host_match = re.search(r"Target Hostname:\s+(\S+)", content)
        port_match = re.search(r"Target Port:\s+(\S+)", content)
        date_match = re.search(r"Start Time:\s+(.+)", content)

        if host_match:
            report.target = host_match.group(1)
        elif target_match:
            report.target = target_match.group(1)
        if date_match:
            report.scan_date = date_match.group(1).strip()

        host = report.target
        port = port_match.group(1) if port_match else "80"

        for line in content.splitlines():
            line = line.strip()
            # Finding lines start with + or -
            finding_match = re.match(r"[+\-]\s+(?:OSVDB-(\d+):\s+)?(.+)", line)
            if finding_match and "Target" not in line and "Start Time" not in line:
                osvdb = finding_match.group(1) or ""
                desc = finding_match.group(2).strip()

                # Extract URI if present
                uri_match = re.search(r"(/[^\s:]+)", desc)
                uri = uri_match.group(1) if uri_match else "/"

                # Extract method
                method = "GET"
                method_match = re.search(r"\b(GET|POST|PUT|DELETE|HEAD|OPTIONS|TRACE)\b", desc)
                if method_match:
                    method = method_match.group(1)

                severity = self._infer_severity(desc)
                finding = NiktoFinding(
                    host=host, port=port, method=method,
                    uri=uri, description=desc, osvdb=osvdb, severity=severity
                )
                report.findings.append(finding)
                report.raw_findings.append(self._finding_to_dict(finding))

        return report

    # ── CSV format ────────────────────────────────────────────────────────
    def _parse_csv(self, content: str) -> NiktoReport:
        report = NiktoReport()
        reader = csv.DictReader(io.StringIO(content))
        for row in reader:
            host = row.get("host", row.get("hostname", ""))
            if not report.target and host:
                report.target = host
            desc = row.get("description", row.get("message", ""))
            severity = self._infer_severity(desc)
            finding = NiktoFinding(
                host=host,
                port=row.get("port", "80"),
                method=row.get("method", "GET"),
                uri=row.get("uri", "/"),
                description=desc,
                osvdb=row.get("osvdb", ""),
                severity=severity,
            )
            report.findings.append(finding)
            report.raw_findings.append(self._finding_to_dict(finding))
        return report

    # ── XML format ────────────────────────────────────────────────────────
    def _parse_xml(self, content: str) -> NiktoReport:
        report = NiktoReport()
        try:
            root = ET.fromstring(content)
            scandetails = root.find(".//scandetails") or root
            report.target = scandetails.attrib.get("targetip", scandetails.attrib.get("targethostname", ""))
            report.scan_date = scandetails.attrib.get("starttime", "")

            for item in root.findall(".//item"):
                desc_el = item.find("description")
                uri_el = item.find("uri")
                method_el = item.find("method")
                osvdb_el = item.find("osvdbid")
                desc = desc_el.text if desc_el is not None else ""
                severity = self._infer_severity(desc)
                finding = NiktoFinding(
                    host=report.target,
                    port=scandetails.attrib.get("targetport", "80"),
                    method=method_el.text if method_el is not None else "GET",
                    uri=uri_el.text if uri_el is not None else "/",
                    description=desc,
                    osvdb=osvdb_el.text if osvdb_el is not None else "",
                    severity=severity,
                )
                report.findings.append(finding)
                report.raw_findings.append(self._finding_to_dict(finding))
        except ET.ParseError as e:
            report.raw_findings.append({"error": f"XML parse error: {e}"})
        return report

    # ── JSON format ────────────────────────────────────────────────────────
    def _parse_json(self, content: str) -> NiktoReport:
        report = NiktoReport()
        try:
            data = json.loads(content)
            if isinstance(data, list):
                data = {"vulnerabilities": data}
            report.target = data.get("host", data.get("target", ""))
            for v in data.get("vulnerabilities", data.get("findings", [])):
                desc = v.get("description", v.get("msg", ""))
                severity = self._infer_severity(desc)
                finding = NiktoFinding(
                    host=report.target,
                    port=str(v.get("port", "80")),
                    method=v.get("method", "GET"),
                    uri=v.get("uri", "/"),
                    description=desc,
                    osvdb=str(v.get("osvdbid", "")),
                    severity=severity,
                )
                report.findings.append(finding)
                report.raw_findings.append(self._finding_to_dict(finding))
        except json.JSONDecodeError:
            report.raw_findings.append({"error": "JSON parse error"})
        return report

    def _infer_severity(self, text: str) -> str:
        text_lower = text.lower()
        for keyword, severity in SEVERITY_MAP.items():
            if keyword in text_lower:
                return severity
        return "Low"

    def _finding_to_dict(self, f: NiktoFinding) -> dict:
        return {
            "tool": "nikto",
            "host": f.host,
            "port": f.port,
            "method": f.method,
            "uri": f.uri,
            "description": f.description,
            "osvdb": f.osvdb,
            "severity": f.severity,
            "title": f"Web Vulnerability: {f.description[:60]}...",
        }
