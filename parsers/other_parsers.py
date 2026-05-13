"""
wapiti_parser.py — Parse Wapiti output
Wapiti saves reports as JSON/XML/HTML/TXT via -f and -o flags
Most common: JSON (recommended: wapiti -u <url> -f json -o report.json)
Also supports piped text output
"""

import json
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import List, Optional


@dataclass
class WapitiFinding:
    category: str
    level: int  # 1=Low, 2=Medium, 3=High, 4=Critical
    description: str
    path: str = ""
    parameter: str = ""
    http_request: str = ""
    curl_command: str = ""
    wstg: List[str] = field(default_factory=list)

    @property
    def severity(self) -> str:
        return {1: "Low", 2: "Medium", 3: "High", 4: "Critical"}.get(self.level, "Info")


@dataclass
class WapitiReport:
    tool: str = "wapiti"
    target: str = ""
    scan_date: str = ""
    findings: List[WapitiFinding] = field(default_factory=list)
    raw_findings: List[dict] = field(default_factory=list)

    def summary(self) -> dict:
        return {
            "target": self.target,
            "total": len(self.findings),
            "by_category": {c: sum(1 for f in self.findings if f.category == c)
                            for c in {f.category for f in self.findings}},
        }


class WapitiParser:
    def parse(self, content: str) -> WapitiReport:
        content = content.strip()
        if content.startswith("{") or content.startswith("["):
            return self._parse_json(content)
        elif content.startswith("<?xml") or "<report" in content:
            return self._parse_xml(content)
        else:
            return self._parse_text(content)

    def _parse_json(self, content: str) -> WapitiReport:
        report = WapitiReport()
        try:
            data = json.loads(content)
            report.target = data.get("infos", {}).get("target", "")
            report.scan_date = data.get("infos", {}).get("date", "")

            for category, vulns in data.get("vulnerabilities", {}).items():
                for v in vulns:
                    finding = WapitiFinding(
                        category=category,
                        level=int(v.get("level", 1)),
                        description=v.get("info", ""),
                        path=v.get("path", ""),
                        parameter=v.get("parameter", ""),
                        http_request=v.get("http_request", ""),
                        curl_command=v.get("curl_command", ""),
                        wstg=v.get("wstg", []),
                    )
                    report.findings.append(finding)
                    report.raw_findings.append(self._finding_to_dict(finding, report.target))

            # Also parse anomalies
            for category, anomalies in data.get("anomalies", {}).items():
                for v in anomalies:
                    finding = WapitiFinding(
                        category=f"Anomaly: {category}",
                        level=int(v.get("level", 1)),
                        description=v.get("info", ""),
                        path=v.get("path", ""),
                    )
                    report.findings.append(finding)
                    report.raw_findings.append(self._finding_to_dict(finding, report.target))

        except json.JSONDecodeError as e:
            report.raw_findings.append({"error": f"JSON parse error: {e}"})
        return report

    def _parse_xml(self, content: str) -> WapitiReport:
        report = WapitiReport()
        try:
            root = ET.fromstring(content)
            info = root.find("generatedBy") or root.find("report_info")
            if info is not None:
                report.target = info.findtext("target", "")
                report.scan_date = info.findtext("generationDate", "")

            for bug in root.findall(".//bug"):
                finding = WapitiFinding(
                    category=bug.findtext("category", "Unknown"),
                    level=int(bug.findtext("level", "1")),
                    description=bug.findtext("description", ""),
                    path=bug.findtext("path", ""),
                    parameter=bug.findtext("parameter", ""),
                    http_request=bug.findtext("http_request", ""),
                )
                report.findings.append(finding)
                report.raw_findings.append(self._finding_to_dict(finding, report.target))
        except ET.ParseError:
            pass
        return report

    def _parse_text(self, content: str) -> WapitiReport:
        """Parse Wapiti's text console output."""
        report = WapitiReport()
        target_match = re.search(r"Attacking\s+(https?://\S+)", content)
        if target_match:
            report.target = target_match.group(1)

        current_category = "Unknown"
        for line in content.splitlines():
            cat_match = re.match(r"\[!\]\s+(.+?)\s*$", line)
            if cat_match:
                current_category = cat_match.group(1)

            vuln_match = re.match(r"\s*Found\s+(.+?)\s+in\s+(.+)", line)
            if vuln_match:
                finding = WapitiFinding(
                    category=current_category,
                    level=2,
                    description=vuln_match.group(1),
                    path=vuln_match.group(2),
                )
                report.findings.append(finding)
                report.raw_findings.append(self._finding_to_dict(finding, report.target))

        return report

    def _finding_to_dict(self, f: WapitiFinding, target: str) -> dict:
        return {
            "tool": "wapiti",
            "target": target,
            "category": f.category,
            "severity": f.severity,
            "description": f.description,
            "path": f.path,
            "parameter": f.parameter,
            "http_request": f.http_request,
            "curl_command": f.curl_command,
            "wstg": f.wstg,
            "title": f"{f.category} vulnerability found",
        }


# ════════════════════════════════════════════════════════════════════════════
# W3AF Parser
# ════════════════════════════════════════════════════════════════════════════

@dataclass
class W3afFinding:
    plugin: str
    name: str
    severity: str
    url: str
    description: str
    fix_guidance: str = ""
    fix_effort: str = ""
    references: List[str] = field(default_factory=list)
    request: str = ""
    response: str = ""


@dataclass
class W3afReport:
    tool: str = "w3af"
    target: str = ""
    scan_date: str = ""
    findings: List[W3afFinding] = field(default_factory=list)
    raw_findings: List[dict] = field(default_factory=list)

    def summary(self) -> dict:
        return {
            "target": self.target,
            "total": len(self.findings),
            "critical": sum(1 for f in self.findings if f.severity.lower() == "critical"),
            "high": sum(1 for f in self.findings if f.severity.lower() == "high"),
            "medium": sum(1 for f in self.findings if f.severity.lower() == "medium"),
            "low": sum(1 for f in self.findings if f.severity.lower() in ("low", "information")),
        }


class W3afParser:
    """
    w3af can output: XML (w3af -o xml_file.xml), HTML, or plain console text.
    Recommended: w3af_console -s script.w3af > output.txt  OR  -o xml_file plugin
    """

    def parse(self, content: str) -> W3afReport:
        content = content.strip()
        if content.startswith("<?xml") or "<w3af-run" in content or "<vulnerability" in content:
            return self._parse_xml(content)
        else:
            return self._parse_text(content)

    def _parse_xml(self, content: str) -> W3afReport:
        report = W3afReport()
        try:
            root = ET.fromstring(content)
            report.target = root.findtext(".//target", "")
            report.scan_date = root.attrib.get("start", "")

            for vuln in root.findall(".//vulnerability"):
                refs = [r.text for r in vuln.findall(".//reference") if r.text]
                finding = W3afFinding(
                    plugin=vuln.findtext("plugin", ""),
                    name=vuln.findtext("name", ""),
                    severity=vuln.findtext("severity", "Low"),
                    url=vuln.findtext("url", ""),
                    description=vuln.findtext("description", ""),
                    fix_guidance=vuln.findtext("fix_guidance", ""),
                    fix_effort=vuln.findtext("fix_effort", ""),
                    references=refs,
                )
                req_el = vuln.find(".//http-request")
                if req_el is not None:
                    finding.request = req_el.text or ""
                report.findings.append(finding)
                report.raw_findings.append(self._finding_to_dict(finding))

            # Also grab info items
            for info in root.findall(".//information"):
                finding = W3afFinding(
                    plugin=info.findtext("plugin", ""),
                    name=info.findtext("name", ""),
                    severity="Information",
                    url=info.findtext("url", ""),
                    description=info.findtext("description", ""),
                )
                report.findings.append(finding)
                report.raw_findings.append(self._finding_to_dict(finding))

        except ET.ParseError as e:
            report.raw_findings.append({"error": f"XML parse error: {e}"})
        return report

    def _parse_text(self, content: str) -> W3afReport:
        report = W3afReport()
        target_match = re.search(r"Target:\s*(https?://\S+)", content)
        if target_match:
            report.target = target_match.group(1)

        # w3af console text output pattern
        severity_pattern = re.compile(
            r"\[(Critical|High|Medium|Low|Information)\]\s+(.+?)(?=\[(?:Critical|High|Medium|Low|Information)\]|\Z)",
            re.DOTALL
        )
        for m in severity_pattern.finditer(content):
            severity = m.group(1)
            block = m.group(2).strip()
            url_m = re.search(r"URL:\s*(\S+)", block)
            plugin_m = re.search(r"plugin:\s*(\S+)", block, re.IGNORECASE)
            finding = W3afFinding(
                plugin=plugin_m.group(1) if plugin_m else "",
                name=block.splitlines()[0][:80],
                severity=severity,
                url=url_m.group(1) if url_m else "",
                description=block,
            )
            report.findings.append(finding)
            report.raw_findings.append(self._finding_to_dict(finding))

        return report

    def _finding_to_dict(self, f: W3afFinding) -> dict:
        return {
            "tool": "w3af",
            "plugin": f.plugin,
            "title": f.name,
            "severity": f.severity,
            "url": f.url,
            "description": f.description,
            "fix_guidance": f.fix_guidance,
            "references": f.references,
        }


# ════════════════════════════════════════════════════════════════════════════
# jwt_tool Parser
# ════════════════════════════════════════════════════════════════════════════

@dataclass
class JwtFinding:
    test_name: str
    result: str  # "VULNERABLE", "NOT VULNERABLE", "ERROR"
    description: str
    token: str = ""
    severity: str = "High"


@dataclass
class JwtReport:
    tool: str = "jwt_tool"
    target: str = ""
    original_token: str = ""
    findings: List[JwtFinding] = field(default_factory=list)
    raw_findings: List[dict] = field(default_factory=list)

    def summary(self) -> dict:
        vulnerable = [f for f in self.findings if f.result == "VULNERABLE"]
        return {
            "tests_run": len(self.findings),
            "vulnerabilities_found": len(vulnerable),
            "findings": [f.test_name for f in vulnerable],
        }


class JwtParser:
    """
    jwt_tool output is always text to stdout.
    Usage: python3 jwt_tool.py <token> -t <url> -M pb | penreport
    OR:    python3 jwt_tool.py <token> -t <url> -M pb > jwt_output.txt
    """

    SEVERITY_MAP = {
        "alg:none": "Critical",
        "null": "Critical",
        "algorithm confusion": "Critical",
        "rs256": "Critical",
        "hs256": "Critical",
        "key confusion": "Critical",
        "injection": "High",
        "brute": "High",
        "crack": "High",
        "weak": "High",
        "kid": "High",
        "jku": "High",
        "x5u": "High",
        "jwks": "High",
        "claim": "Medium",
        "expiry": "Medium",
        "replay": "Medium",
    }

    def parse(self, content: str) -> JwtReport:
        report = JwtReport()

        # Extract original token
        token_match = re.search(r"Original JWT:\s*\n\s*([A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]*)", content)
        if token_match:
            report.original_token = token_match.group(1)

        target_match = re.search(r"Target:\s*(\S+)", content)
        if target_match:
            report.target = target_match.group(1)

        # Parse test results — jwt_tool marks results with symbols
        # [+] or [*] = info, [!] or [VULNERABLE] = vulnerable, [-] = not vulnerable
        current_test = None
        current_lines = []

        for line in content.splitlines():
            line_stripped = line.strip()

            # New test section
            test_match = re.match(r"\[[-+!*]\]\s+(?:Test|Attempting|Checking|Scanning|Trying):\s*(.+)", line_stripped)
            if test_match:
                if current_test and current_lines:
                    self._flush_finding(report, current_test, "\n".join(current_lines))
                current_test = test_match.group(1).strip()
                current_lines = []
                continue

            # Vulnerability found markers
            if re.search(r"VULNERABLE|is vulnerable|Looks like|found vuln|Forged token|Successfully", line_stripped, re.IGNORECASE):
                if current_test is None:
                    current_test = "Unknown Test"
                current_lines.append(line_stripped)
                self._flush_finding(report, current_test, "\n".join(current_lines), vulnerable=True)
                current_test = None
                current_lines = []
            elif current_test:
                current_lines.append(line_stripped)

        # Flush last block
        if current_test and current_lines:
            self._flush_finding(report, current_test, "\n".join(current_lines))

        # Fallback: look for any explicit VULNERABLE lines
        if not report.findings:
            for line in content.splitlines():
                if "VULNERABLE" in line.upper():
                    finding = JwtFinding(
                        test_name=line.strip()[:80],
                        result="VULNERABLE",
                        description=line.strip(),
                        severity="High",
                    )
                    report.findings.append(finding)
                    report.raw_findings.append(self._finding_to_dict(finding))

        return report

    def _flush_finding(self, report: JwtReport, test_name: str, description: str, vulnerable: bool = False):
        result = "VULNERABLE" if vulnerable else "NOT VULNERABLE"
        if not vulnerable and re.search(r"VULNERABLE|is vulnerable|Forged", description, re.IGNORECASE):
            result = "VULNERABLE"
            vulnerable = True

        if not vulnerable:
            return  # Only report actual vulnerabilities

        severity = self._infer_severity(test_name + " " + description)
        finding = JwtFinding(
            test_name=test_name,
            result=result,
            description=description,
            severity=severity,
        )
        report.findings.append(finding)
        report.raw_findings.append(self._finding_to_dict(finding))

    def _infer_severity(self, text: str) -> str:
        text_lower = text.lower()
        for kw, sev in self.SEVERITY_MAP.items():
            if kw in text_lower:
                return sev
        return "High"

    def _finding_to_dict(self, f: JwtFinding) -> dict:
        return {
            "tool": "jwt_tool",
            "title": f"JWT Vulnerability: {f.test_name}",
            "result": f.result,
            "severity": f.severity,
            "description": f.description,
        }
