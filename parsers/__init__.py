"""parsers/__init__.py — Auto-detect tool and parse output."""

from .nmap_parser import NmapParser, NmapReport
from .nikto_parser import NiktoParser, NiktoReport
from .other_parsers import WapitiParser, WapitiReport, W3afParser, W3afReport, JwtParser, JwtReport

PARSERS = {
    "nmap": NmapParser,
    "nikto": NiktoParser,
    "wapiti": WapitiParser,
    "w3af": W3afParser,
    "jwt_tool": JwtParser,
}


def auto_detect_tool(content: str) -> str:
    """Heuristically detect which tool produced the output."""
    content_lower = content[:2000].lower()
    if "nmap scan report" in content_lower or "<nmaprun" in content_lower or "starting nmap" in content_lower:
        return "nmap"
    if "nikto" in content_lower or "osvdb" in content_lower or "target ip:" in content_lower:
        return "nikto"
    if "wapiti" in content_lower or '"vulnerabilities"' in content_lower and '"anomalies"' in content_lower:
        return "wapiti"
    if "w3af" in content_lower or "<w3af-run" in content_lower:
        return "w3af"
    if "jwt" in content_lower or "eyj" in content_lower or "algorithm confusion" in content_lower:
        return "jwt_tool"
    return "unknown"


def parse_output(content: str, tool: str = "auto") -> dict:
    """Parse tool output and return normalized findings dict."""
    if tool == "auto":
        tool = auto_detect_tool(content)

    parser_cls = PARSERS.get(tool)
    if not parser_cls:
        return {"tool": "unknown", "raw": content, "raw_findings": []}

    parser = parser_cls()
    report = parser.parse(content)
    return {
        "tool": tool,
        "report": report,
        "raw_findings": report.raw_findings,
        "summary": report.summary() if hasattr(report, "summary") else {},
    }
