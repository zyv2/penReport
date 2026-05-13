"""
reports/generator.py — Generate professional pentest reports in HTML/Markdown/PDF-ready HTML.
Templates: professional, executive, remediation
PDF export via WeasyPrint (optional) or wkhtmltopdf fallback.
"""

import json
import os
import subprocess
import shutil
from datetime import datetime
from typing import List, Dict, Any, Optional

try:
    import weasyprint
    _WEASYPRINT = True
except ImportError:
    _WEASYPRINT = False


SEVERITY_COLORS = {
    "Critical": "#7B0000",
    "High": "#C0392B",
    "Medium": "#E67E22",
    "Low": "#27AE60",
    "Info": "#2980B9",
    "Information": "#2980B9",
}

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Info", "Information"]


def severity_score(s: str) -> int:
    return {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}.get(s, 4)


# ── Port risk classification ───────────────────────────────────────────────────

_PORT_RISK: Dict[int, tuple] = {
    # (label, color, note)
    21:   ("FTP",          "#C0392B", "Cleartext protocol — credentials and data exposed"),
    22:   ("SSH",          "#27AE60", "Encrypted remote access — verify key-based auth enforced"),
    23:   ("Telnet",       "#7B0000", "Cleartext protocol — replace with SSH immediately"),
    25:   ("SMTP",         "#E67E22", "Mail relay — verify authentication and relay restrictions"),
    53:   ("DNS",          "#2980B9", "DNS service — check for zone transfer and cache poisoning"),
    80:   ("HTTP",         "#E67E22", "Unencrypted web — redirect to HTTPS"),
    110:  ("POP3",         "#E67E22", "Cleartext mail retrieval — upgrade to POP3S (995)"),
    111:  ("RPC",          "#C0392B", "RPC portmapper — often exploited; restrict or disable"),
    135:  ("RPC/DCOM",     "#C0392B", "Windows RPC — common attack surface; restrict firewall"),
    139:  ("NetBIOS",      "#C0392B", "Legacy Windows file sharing — disable if not required"),
    143:  ("IMAP",         "#E67E22", "Cleartext mail — upgrade to IMAPS (993)"),
    389:  ("LDAP",         "#E67E22", "Directory service — verify authentication required"),
    443:  ("HTTPS",        "#27AE60", "Encrypted web — verify TLS version and cipher strength"),
    445:  ("SMB",          "#7B0000", "Windows file sharing — high-value exploit target (EternalBlue)"),
    465:  ("SMTPS",        "#27AE60", "Encrypted SMTP — verify certificate validity"),
    514:  ("Syslog",       "#E67E22", "Unencrypted syslog — log data exposed in transit"),
    587:  ("SMTP/Sub",     "#2980B9", "Mail submission — verify STARTTLS enforced"),
    993:  ("IMAPS",        "#27AE60", "Encrypted IMAP — verify certificate validity"),
    995:  ("POP3S",        "#27AE60", "Encrypted POP3 — verify certificate validity"),
    1433: ("MSSQL",        "#7B0000", "SQL Server — database port exposed; restrict to app servers"),
    1521: ("Oracle DB",    "#7B0000", "Oracle database — restrict access; change default credentials"),
    2049: ("NFS",          "#C0392B", "Network filesystem — check exports; may expose sensitive files"),
    3306: ("MySQL",        "#C0392B", "MySQL database — should not be internet-facing"),
    3389: ("RDP",          "#7B0000", "Remote Desktop — primary ransomware entry point; restrict immediately"),
    5432: ("PostgreSQL",   "#C0392B", "PostgreSQL — restrict to application servers only"),
    5900: ("VNC",          "#7B0000", "VNC remote access — often unauthenticated or weak password"),
    5985: ("WinRM-HTTP",   "#C0392B", "Windows Remote Management over HTTP — restrict access"),
    5986: ("WinRM-HTTPS",  "#E67E22", "Windows Remote Management over HTTPS — verify auth"),
    6379: ("Redis",        "#7B0000", "Redis — default config has no authentication; often exposed"),
    8080: ("HTTP-alt",     "#E67E22", "Alternate HTTP port — verify no dev/admin panel exposed"),
    8443: ("HTTPS-alt",    "#E67E22", "Alternate HTTPS port — verify no dev/admin panel exposed"),
    8888: ("HTTP-dev",     "#E67E22", "Common dev server port — should not be internet-facing"),
    9200: ("Elasticsearch","#7B0000", "Elasticsearch — default has no auth; data often fully exposed"),
    27017:("MongoDB",      "#7B0000", "MongoDB — default config has no authentication"),
}


def _port_risk_flag(port: int) -> tuple:
    """Return (label, color, note) for a port number, or a default for unknown ports."""
    if port in _PORT_RISK:
        return _PORT_RISK[port]
    if port < 1024:
        return ("Well-known", "#2980B9", "Low-numbered port — verify service is intentional")
    if 1024 <= port < 8000:
        return ("Registered", "#64748B", "Registered port — verify service and access controls")
    return ("High port", "#64748B", "High-numbered port — verify service is intentional")


def _ports_table_html(open_ports: List[dict], scripts: dict = None) -> str:
    """Render a styled HTML table for open ports from a nmap finding."""
    if not open_ports:
        return ""

    scripts = scripts or {}

    # Risk summary counts for the mini legend
    flags = [_port_risk_flag(p.get("port", 0)) for p in open_ports]
    critical_count = sum(1 for _, c, _ in flags if c in ("#7B0000",))
    high_count     = sum(1 for _, c, _ in flags if c == "#C0392B")
    medium_count   = sum(1 for _, c, _ in flags if c == "#E67E22")

    rows = ""
    for p in sorted(open_ports, key=lambda x: x.get("port", 0)):
        port_num  = p.get("port", "")
        protocol  = p.get("protocol", "tcp")
        service   = p.get("service", "unknown")
        version   = p.get("version", "")
        label, color, note = _port_risk_flag(port_num)

        # NSE script output
        script_html = ""
        port_scripts = scripts.get(str(port_num)) or scripts.get(port_num, {})
        if port_scripts:
            script_items = "".join(
                f'<div style="margin-top:4px"><code style="font-size:10px;color:#94A3B8">'
                f'[{sid}]</code> <span style="font-size:11px;color:#CBD5E1">'
                f'{sout[:200]}</span></div>'
                for sid, sout in list(port_scripts.items())[:5]
            )
            script_html = f'<div style="padding:6px 12px 8px;background:#0D1117;border-top:1px solid #1E293B">{script_items}</div>'

        rows += f"""
        <tr>
          <td style="font-family:monospace;font-weight:700;font-size:13px;color:#E2E8F0;padding:9px 14px;white-space:nowrap">
            {port_num}/{protocol}
          </td>
          <td style="padding:9px 14px">
            <span style="background:{color};color:#fff;font-size:10px;font-weight:700;padding:2px 7px;border-radius:3px;text-transform:uppercase;letter-spacing:0.5px">{label}</span>
          </td>
          <td style="font-family:monospace;font-size:12px;color:#00D9FF;padding:9px 14px">{service}</td>
          <td style="font-size:12px;color:#CBD5E1;padding:9px 14px">{version or '<span style="color:#475569">—</span>'}</td>
          <td style="font-size:11px;color:#94A3B8;padding:9px 14px">{note}</td>
        </tr>
        {'<tr><td colspan="5" style="padding:0">' + script_html + '</td></tr>' if script_html else ''}"""

    legend = ""
    if critical_count or high_count or medium_count:
        parts = []
        if critical_count: parts.append(f'<span style="color:#7B0000;font-weight:700">{critical_count} Critical</span>')
        if high_count:     parts.append(f'<span style="color:#C0392B;font-weight:700">{high_count} High</span>')
        if medium_count:   parts.append(f'<span style="color:#E67E22;font-weight:700">{medium_count} Medium</span>')
        legend = '<div style="font-size:11px;color:#94A3B8;margin-top:8px">Risk flags: ' + '  ·  '.join(parts) + '</div>'

    return f"""
    <div style="margin:14px 0 4px;overflow-x:auto">
      <table style="width:100%;border-collapse:collapse;background:#0F1117;border:1px solid #1E293B;border-radius:6px;overflow:hidden">
        <thead>
          <tr style="background:#1A1D2E">
            <th style="text-align:left;padding:8px 14px;font-size:11px;color:#64748B;letter-spacing:1px;text-transform:uppercase;border-bottom:1px solid #1E293B">Port</th>
            <th style="text-align:left;padding:8px 14px;font-size:11px;color:#64748B;letter-spacing:1px;text-transform:uppercase;border-bottom:1px solid #1E293B">Risk</th>
            <th style="text-align:left;padding:8px 14px;font-size:11px;color:#64748B;letter-spacing:1px;text-transform:uppercase;border-bottom:1px solid #1E293B">Service</th>
            <th style="text-align:left;padding:8px 14px;font-size:11px;color:#64748B;letter-spacing:1px;text-transform:uppercase;border-bottom:1px solid #1E293B">Version</th>
            <th style="text-align:left;padding:8px 14px;font-size:11px;color:#64748B;letter-spacing:1px;text-transform:uppercase;border-bottom:1px solid #1E293B">Note</th>
          </tr>
        </thead>
        <tbody>{rows}
        </tbody>
      </table>
      {legend}
    </div>"""


def _network_exposure_section(findings: List[dict]) -> str:
    """
    Build a dedicated Network Exposure section summarising all nmap hosts
    in one place at the top of the report — before individual finding cards.
    """
    nmap_findings = [
        f for f in findings
        if f.get("tool") == "nmap" and (
            f.get("open_ports") or
            (isinstance(f.get("raw_data"), dict) and f["raw_data"].get("open_ports"))
        )
    ]
    if not nmap_findings:
        return ""

    # Collect all unique ports across all hosts for summary stats
    all_ports = []
    for f in nmap_findings:
        ports = f.get("open_ports") or (f.get("raw_data") or {}).get("open_ports") or []
        all_ports.extend(ports)

    total_hosts = len(nmap_findings)
    total_ports = len(all_ports)
    unique_services = sorted({p.get("service", "") for p in all_ports if p.get("service")})

    # Build per-host rows for the summary table
    host_rows = ""
    for f in nmap_findings:
        host_ip  = f.get("affected_host") or f.get("host") or "unknown"
        hostname = f.get("hostname") or (f.get("raw_data") or {}).get("hostname") or ""
        os_guess = f.get("os") or (f.get("raw_data") or {}).get("os") or ""
        sev_color = SEVERITY_COLORS.get(f.get("severity", "Info"), "#2980B9")
        ports = f.get("open_ports") or (f.get("raw_data") or {}).get("open_ports") or []
        port_chips = " ".join(
            f'<code style="font-size:10px;background:#1E293B;color:{_port_risk_flag(p.get("port",0))[1]};'
            f'padding:2px 5px;border-radius:3px;margin:1px">{p.get("port")}/{p.get("protocol","tcp")}</code>'
            for p in sorted(ports, key=lambda x: x.get("port", 0))
        )
        host_rows += f"""
        <tr>
          <td style="padding:9px 14px;font-family:monospace;font-size:12px;color:#E2E8F0">{host_ip}</td>
          <td style="padding:9px 14px;font-size:12px;color:#94A3B8">{hostname or "—"}</td>
          <td style="padding:9px 14px;font-size:12px;color:#94A3B8">{os_guess or "—"}</td>
          <td style="padding:9px 14px"><span style="background:{sev_color};color:#fff;font-size:10px;font-weight:700;padding:2px 7px;border-radius:3px">{f.get("severity","Info")}</span></td>
          <td style="padding:9px 14px;font-size:12px">{len(ports)} open &nbsp; {port_chips}</td>
        </tr>"""

    return f"""
    <div class="section-block" id="network-exposure" style="margin-bottom:40px">
      <h2 style="font-size:22px;font-weight:700;color:#E2E8F0;margin:0 0 6px">Network Exposure</h2>
      <div style="font-size:13px;color:#64748B;margin-bottom:20px">
        {total_hosts} host(s) scanned &nbsp;·&nbsp; {total_ports} open port(s) total
        &nbsp;·&nbsp; Services: {', '.join(unique_services[:12]) or 'none'}
      </div>

      <table style="width:100%;border-collapse:collapse;background:#0F1117;border:1px solid #1E293B;border-radius:6px;overflow:hidden;margin-bottom:8px">
        <thead>
          <tr style="background:#1A1D2E">
            <th style="text-align:left;padding:8px 14px;font-size:11px;color:#64748B;letter-spacing:1px;text-transform:uppercase;border-bottom:1px solid #1E293B">IP Address</th>
            <th style="text-align:left;padding:8px 14px;font-size:11px;color:#64748B;letter-spacing:1px;text-transform:uppercase;border-bottom:1px solid #1E293B">Hostname</th>
            <th style="text-align:left;padding:8px 14px;font-size:11px;color:#64748B;letter-spacing:1px;text-transform:uppercase;border-bottom:1px solid #1E293B">OS</th>
            <th style="text-align:left;padding:8px 14px;font-size:11px;color:#64748B;letter-spacing:1px;text-transform:uppercase;border-bottom:1px solid #1E293B">Risk</th>
            <th style="text-align:left;padding:8px 14px;font-size:11px;color:#64748B;letter-spacing:1px;text-transform:uppercase;border-bottom:1px solid #1E293B">Open Ports</th>
          </tr>
        </thead>
        <tbody>{host_rows}</tbody>
      </table>
    </div>"""



def _risk_rating_table(findings: List[dict]) -> str:
    counts = {s: sum(1 for f in findings if f.get("severity") == s) for s in SEVERITY_ORDER}
    rows = ""
    for sev in SEVERITY_ORDER:
        count = counts.get(sev, 0)
        if count == 0:
            continue
        color = SEVERITY_COLORS.get(sev, "#999")
        rows += f"""
        <tr>
            <td><span class="badge" style="background:{color}">{sev}</span></td>
            <td>{count}</td>
        </tr>"""
    return f"""
    <table class="risk-table">
        <thead><tr><th>Severity</th><th>Count</th></tr></thead>
        <tbody>{rows}</tbody>
    </table>"""


def _finding_card(f: dict, idx: int) -> str:
    sev   = f.get("severity", "Info")
    color = SEVERITY_COLORS.get(sev, "#999")
    tool  = f.get("tool", "").upper()
    title = f.get("title", "Untitled Finding")
    desc  = f.get("description", "").replace("\n", "<br>")
    host  = f.get("affected_host") or f.get("host") or f.get("url") or f.get("affected_url") or ""
    rec   = f.get("recommendation") or ""
    notes = f.get("pentester_notes") or ""

    # ── Port table for nmap findings ─────────────────────────────────────────
    ports_html = ""
    if f.get("tool") == "nmap":
        open_ports = f.get("open_ports") or []
        if not open_ports:
            raw = f.get("raw_data")
            if raw and isinstance(raw, (str, dict)):
                raw_dict = json.loads(raw) if isinstance(raw, str) else raw
                open_ports = raw_dict.get("open_ports", [])
        scripts = f.get("scripts") or {}
        if not scripts:
            raw = f.get("raw_data")
            if raw:
                raw_dict = json.loads(raw) if isinstance(raw, str) else raw
                scripts  = raw_dict.get("scripts", {})
        if open_ports:
            ports_html = f"""
            <div class="section">
              <h4>Open Ports ({len(open_ports)})</h4>
              {_ports_table_html(open_ports, scripts)}
            </div>"""

    # ── WSTG / PoC from raw_data ─────────────────────────────────────────────
    extra = ""
    raw = f.get("raw_data")
    if raw:
        try:
            raw_dict = json.loads(raw) if isinstance(raw, str) else raw
            if raw_dict.get("curl_command"):
                extra += f'<div class="code-block"><strong>PoC:</strong><br><code>{raw_dict["curl_command"]}</code></div>'
            if raw_dict.get("wstg"):
                refs = ", ".join(raw_dict["wstg"])
                extra += f'<div class="reference"><strong>WSTG:</strong> {refs}</div>'
        except Exception:
            pass

    # ── CVSS / risk score badge ──────────────────────────────────────────────
    score_html = ""
    risk  = f.get("risk_score")
    cvss  = f.get("cvss_score")
    label = f.get("risk_label", "")
    if risk is not None:
        sc, lbl = risk, label or "—"
        sc_color = "#7B0000" if sc>=9 else "#C0392B" if sc>=7 else "#E67E22" if sc>=4 else "#27AE60"
        score_html = f'<span style="background:{sc_color};color:#fff;font-size:10px;font-weight:700;padding:2px 8px;border-radius:3px;margin-left:6px">{lbl} {sc:.1f}</span>'
    elif cvss:
        sc_color = "#7B0000" if cvss>=9 else "#C0392B" if cvss>=7 else "#E67E22" if cvss>=4 else "#27AE60"
        score_html = f'<span style="background:{sc_color};color:#fff;font-size:10px;font-weight:700;padding:2px 8px;border-radius:3px;margin-left:6px">CVSS {cvss:.1f}</span>'

    return f"""
    <div class="finding-card" id="finding-{idx}">
        <div class="finding-header" style="border-left: 5px solid {color}">
            <div class="finding-meta">
                <span class="badge" style="background:{color}">{sev}</span>
                <span class="tool-badge">{tool}</span>
                <span class="finding-id">FIND-{idx:03d}</span>
                {score_html}
            </div>
            <h3 class="finding-title">{title}</h3>
            {f'<div class="affected"><strong>Affected:</strong> <code>{host}</code></div>' if host else ''}
        </div>
        <div class="finding-body">
            {ports_html}
            <div class="section">
                <h4>Description</h4>
                <p>{desc}</p>
            </div>
            {f'<div class="section"><h4>Recommendation</h4><p>{rec}</p></div>' if rec else '<div class="section recommendation-placeholder"><h4>Recommendation</h4><p class="placeholder">⚠ Add recommendation here</p></div>'}
            {f'<div class="section"><h4>Pentester Notes</h4><p>{notes}</p></div>' if notes else ''}
            {extra}
        </div>
    </div>"""


# ════════════════════════════════════════════════════════════════════════════
# TEMPLATE: PROFESSIONAL (Dark Header, Formal)
# ════════════════════════════════════════════════════════════════════════════

def generate_professional(meta: dict, findings: List[dict], engagement: dict) -> str:
    company = meta.get("company", "Security Firm")
    lead = meta.get("lead_pentester", "Lead Pentester")
    team = meta.get("team", [])
    client = engagement.get("client_name", "Client Organization")
    title = engagement.get("title", "Penetration Test Report")
    scope = engagement.get("scope", "As defined in the Rules of Engagement")
    start_date = engagement.get("start_date", "")
    end_date = engagement.get("end_date", "")
    pentest_type = engagement.get("pentest_type", "Web Application")
    exec_summary = meta.get("executive_summary", "")
    methodology = meta.get("methodology", "")
    date_generated = datetime.now().strftime("%B %d, %Y")

    sorted_findings = sorted(findings, key=lambda f: severity_score(f.get("severity", "Info")))
    findings_html = "\n".join(_finding_card(f, i + 1) for i, f in enumerate(sorted_findings))
    network_section = _network_exposure_section(sorted_findings)
    risk_table = _risk_rating_table(sorted_findings)
    toc_items = "\n".join(
        f'<li><a href="#finding-{i+1}">FIND-{i+1:03d} — {f.get("title","")[:60]}</a></li>'
        for i, f in enumerate(sorted_findings)
    )
    team_html = " &bull; ".join(team) if team else "N/A"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{title} — {client}</title>
<style>
  @import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Sans:wght@300;400;600;700&family=IBM+Plex+Mono:wght@400;600&display=swap');

  :root {{
    --dark: #0D1117;
    --dark-2: #161B22;
    --dark-3: #21262D;
    --border: #30363D;
    --text: #C9D1D9;
    --text-muted: #8B949E;
    --accent: #58A6FF;
    --critical: #7B0000;
    --high: #C0392B;
    --medium: #E67E22;
    --low: #27AE60;
  }}

  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ font-family: 'IBM Plex Sans', sans-serif; background: #f5f5f5; color: #1a1a1a; }}

  /* Cover Page */
  .cover {{
    background: var(--dark);
    color: var(--text);
    min-height: 100vh;
    display: flex;
    flex-direction: column;
    justify-content: center;
    padding: 80px;
    page-break-after: always;
    position: relative;
    overflow: hidden;
  }}
  .cover::before {{
    content: '';
    position: absolute;
    top: 0; right: 0;
    width: 40%;
    height: 100%;
    background: linear-gradient(135deg, #58A6FF22 0%, transparent 70%);
  }}
  .cover-company {{ font-size: 14px; letter-spacing: 4px; text-transform: uppercase; color: var(--accent); margin-bottom: 60px; }}
  .cover-title {{ font-size: 52px; font-weight: 700; line-height: 1.1; margin-bottom: 20px; }}
  .cover-subtitle {{ font-size: 22px; color: var(--text-muted); margin-bottom: 60px; }}
  .cover-divider {{ width: 60px; height: 3px; background: var(--accent); margin-bottom: 40px; }}
  .cover-meta {{ display: grid; grid-template-columns: 1fr 1fr; gap: 30px; max-width: 600px; }}
  .cover-meta-item {{ border-left: 2px solid var(--border); padding-left: 16px; }}
  .cover-meta-label {{ font-size: 11px; letter-spacing: 2px; text-transform: uppercase; color: var(--text-muted); margin-bottom: 6px; }}
  .cover-meta-value {{ font-size: 16px; color: var(--text); }}
  .cover-confidential {{
    position: absolute; bottom: 40px; right: 80px;
    font-size: 11px; letter-spacing: 3px; text-transform: uppercase;
    color: #C0392B; border: 1px solid #C0392B; padding: 6px 16px;
  }}

  /* Layout */
  .container {{ max-width: 900px; margin: 0 auto; padding: 40px 20px; }}
  .page-break {{ page-break-before: always; }}

  /* Section Headers */
  .section-header {{
    border-bottom: 2px solid #1a1a1a;
    padding-bottom: 12px;
    margin: 50px 0 30px;
    font-size: 22px;
    font-weight: 700;
    letter-spacing: 1px;
  }}
  .section-header span {{ color: var(--accent); margin-right: 8px; }}

  /* Executive Summary */
  .exec-summary {{
    background: white;
    border: 1px solid #e0e0e0;
    border-radius: 4px;
    padding: 30px;
    margin-bottom: 30px;
    line-height: 1.8;
  }}

  /* Risk table */
  .risk-table {{ width: 100%; border-collapse: collapse; margin-bottom: 30px; background: white; }}
  .risk-table th {{ background: #1a1a1a; color: white; padding: 12px 16px; text-align: left; font-size: 12px; letter-spacing: 1px; text-transform: uppercase; }}
  .risk-table td {{ padding: 12px 16px; border-bottom: 1px solid #e0e0e0; }}

  /* Findings */
  .finding-card {{
    background: white;
    border: 1px solid #e0e0e0;
    border-radius: 4px;
    margin-bottom: 24px;
    overflow: hidden;
  }}
  .finding-header {{ padding: 20px 24px; background: #fafafa; }}
  .finding-meta {{ display: flex; align-items: center; gap: 10px; margin-bottom: 10px; }}
  .finding-title {{ font-size: 18px; font-weight: 600; }}
  .finding-id {{ font-family: 'IBM Plex Mono', monospace; font-size: 12px; color: #666; }}
  .affected {{ margin-top: 8px; font-size: 14px; color: #444; }}
  .affected code {{ background: #f0f0f0; padding: 2px 6px; border-radius: 3px; font-family: 'IBM Plex Mono', monospace; }}
  .finding-body {{ padding: 24px; }}
  .finding-body .section {{ margin-bottom: 20px; }}
  .finding-body h4 {{ font-size: 12px; text-transform: uppercase; letter-spacing: 1px; color: #666; margin-bottom: 8px; }}
  .finding-body p {{ line-height: 1.7; color: #333; }}
  .recommendation-placeholder p.placeholder {{ color: #e67e22; font-style: italic; }}

  .badge {{ display: inline-block; padding: 4px 12px; border-radius: 3px; color: white; font-size: 12px; font-weight: 600; text-transform: uppercase; letter-spacing: 1px; }}
  .tool-badge {{ background: #1a1a1a; color: white; font-size: 11px; padding: 3px 8px; border-radius: 3px; font-family: 'IBM Plex Mono', monospace; }}

  .code-block {{ background: #f6f8fa; border: 1px solid #e0e0e0; border-radius: 4px; padding: 16px; margin-top: 12px; font-family: 'IBM Plex Mono', monospace; font-size: 13px; overflow-x: auto; }}
  .reference {{ margin-top: 8px; font-size: 13px; color: #444; }}

  /* TOC */
  .toc {{ background: white; border: 1px solid #e0e0e0; padding: 30px; margin-bottom: 30px; }}
  .toc ol {{ padding-left: 20px; line-height: 2; }}
  .toc a {{ color: #1a1a1a; text-decoration: none; }}
  .toc a:hover {{ color: #58A6FF; }}
  .toc-sub {{ list-style: none; padding-left: 20px; font-size: 14px; }}
  .toc-sub li {{ line-height: 2; }}

  /* Metadata table */
  .meta-table {{ width: 100%; border-collapse: collapse; background: white; border: 1px solid #e0e0e0; }}
  .meta-table td {{ padding: 14px 20px; border-bottom: 1px solid #e0e0e0; font-size: 15px; }}
  .meta-table td:first-child {{ font-weight: 600; width: 35%; background: #fafafa; }}

  /* Footer */
  .footer {{ text-align: center; padding: 40px; color: #999; font-size: 13px; border-top: 1px solid #e0e0e0; margin-top: 60px; }}

  @media print {{
    .cover {{ min-height: 100vh; }}
    .page-break {{ page-break-before: always; }}
    body {{ background: white; }}
  }}
</style>
</head>
<body>

<!-- COVER PAGE -->
<div class="cover">
  <div class="cover-company">{company}</div>
  <div class="cover-title">{title}</div>
  <div class="cover-subtitle">{client}</div>
  <div class="cover-divider"></div>
  <div class="cover-meta">
    <div class="cover-meta-item">
      <div class="cover-meta-label">Assessment Type</div>
      <div class="cover-meta-value">{pentest_type}</div>
    </div>
    <div class="cover-meta-item">
      <div class="cover-meta-label">Lead Analyst</div>
      <div class="cover-meta-value">{lead}</div>
    </div>
    <div class="cover-meta-item">
      <div class="cover-meta-label">Testing Period</div>
      <div class="cover-meta-value">{start_date} — {end_date}</div>
    </div>
    <div class="cover-meta-item">
      <div class="cover-meta-label">Report Date</div>
      <div class="cover-meta-value">{date_generated}</div>
    </div>
  </div>
  <div class="cover-confidential">Confidential</div>
</div>

<div class="container">

  <!-- ENGAGEMENT DETAILS -->
  <div class="section-header"><span>01</span> Engagement Details</div>
  <table class="meta-table">
    <tr><td>Client</td><td>{client}</td></tr>
    <tr><td>Assessment Title</td><td>{title}</td></tr>
    <tr><td>Assessment Type</td><td>{pentest_type}</td></tr>
    <tr><td>Scope</td><td>{scope}</td></tr>
    <tr><td>Testing Start</td><td>{start_date}</td></tr>
    <tr><td>Testing End</td><td>{end_date}</td></tr>
    <tr><td>Report Date</td><td>{date_generated}</td></tr>
    <tr><td>Lead Pentester</td><td>{lead}</td></tr>
    <tr><td>Team Members</td><td>{team_html}</td></tr>
    <tr><td>Consulting Firm</td><td>{company}</td></tr>
    <tr><td>Classification</td><td>Confidential — Client Eyes Only</td></tr>
  </table>

  <!-- EXECUTIVE SUMMARY -->
  <div class="section-header"><span>02</span> Executive Summary</div>
  <div class="exec-summary">
    {exec_summary if exec_summary else '<p style="color:#999;font-style:italic;">Executive summary pending — add via --edit or web interface.</p>'}
  </div>

  <!-- RISK OVERVIEW -->
  <div class="section-header"><span>03</span> Risk Overview</div>
  {risk_table}

  <!-- TABLE OF CONTENTS FOR FINDINGS -->
  <div class="section-header"><span>04</span> Findings Index</div>
  <div class="toc">
    <ol class="toc-sub">{toc_items}</ol>
  </div>

  <!-- METHODOLOGY -->
  <div class="section-header"><span>05</span> Methodology</div>
  <div class="exec-summary">
    {methodology if methodology else """
    <p>This assessment was conducted following industry-standard methodologies including OWASP Testing Guide (OTG),
    PTES (Penetration Testing Execution Standard), and NIST SP 800-115. Tools utilized include Nmap for network
    reconnaissance, Nikto for web server analysis, Wapiti and W3AF for web application vulnerability scanning,
    and jwt_tool for JWT token analysis. Findings were manually verified where applicable.</p>
    """}
  </div>

  <!-- NETWORK EXPOSURE (auto-populated from nmap findings) -->
  {network_section}

  <!-- DETAILED FINDINGS -->
  <div class="section-header page-break"><span>06</span> Detailed Findings</div>
  {findings_html if findings_html else '<p style="color:#999">No findings imported yet.</p>'}

  <!-- FOOTER -->
  <div class="footer">
    <p>This report was generated by PenReport &mdash; {company}</p>
    <p style="margin-top:8px;">CONFIDENTIAL — This document contains sensitive security information. Do not distribute.</p>
  </div>

</div>
</body>
</html>"""


# ════════════════════════════════════════════════════════════════════════════
# TEMPLATE: EXECUTIVE (High-level, less technical)
# ════════════════════════════════════════════════════════════════════════════

def generate_executive(meta: dict, findings: List[dict], engagement: dict) -> str:
    """Minimal executive-level report — no technical details."""
    company = meta.get("company", "Security Firm")
    client = engagement.get("client_name", "Client")
    title = engagement.get("title", "Security Assessment")
    date_generated = datetime.now().strftime("%B %d, %Y")
    exec_summary = meta.get("executive_summary", "")
    sorted_findings = sorted(findings, key=lambda f: severity_score(f.get("severity", "Info")))

    critical = sum(1 for f in sorted_findings if f.get("severity") == "Critical")
    high     = sum(1 for f in sorted_findings if f.get("severity") == "High")
    medium   = sum(1 for f in sorted_findings if f.get("severity") == "Medium")
    low      = sum(1 for f in sorted_findings if f.get("severity") in ("Low", "Info"))

    cards = ""
    for f in sorted_findings:
        sev   = f.get("severity", "Info")
        color = SEVERITY_COLORS.get(sev, "#999")
        risk  = f.get("risk_score") or f.get("cvss_score")
        risk_cell = f'<td style="font-weight:700;color:{color}">{risk:.1f}</td>' if risk else '<td>—</td>'
        cards += f"""
        <tr>
            <td><span style="background:{color};color:white;padding:3px 10px;border-radius:3px;font-size:12px;font-weight:600">{sev}</span></td>
            <td>{f.get("title","")}</td>
            <td>{f.get("tool","").upper()}</td>
            <td>{f.get("affected_host") or f.get("host") or ""}</td>
            {risk_cell}
        </tr>"""

    # Compact network exposure table for executive audience
    nmap_findings = [f for f in sorted_findings if f.get("tool") == "nmap"]
    net_table = ""
    if nmap_findings:
        net_rows = ""
        for f in nmap_findings:
            host_ip  = f.get("affected_host") or f.get("host") or ""
            hostname = f.get("hostname") or ""
            ports    = f.get("open_ports") or (f.get("raw_data") or {}).get("open_ports") or []
            risky    = [p for p in ports if p.get("port") in _PORT_RISK
                        and _PORT_RISK[p["port"]][1] in ("#7B0000","#C0392B","#E67E22")]
            port_list = ", ".join(
                f'{p.get("port")}/{p.get("protocol","tcp")} ({p.get("service","?")})'
                for p in sorted(ports, key=lambda x: x.get("port",0))
            )
            net_rows += f"""
            <tr>
              <td style="font-family:monospace;padding:10px 12px">{host_ip}</td>
              <td style="padding:10px 12px;color:#555">{hostname or "—"}</td>
              <td style="padding:10px 12px;font-weight:700;color:{"#C0392B" if risky else "#27AE60"}">{len(risky)} risky / {len(ports)} open</td>
              <td style="padding:10px 12px;font-size:12px;color:#555">{port_list or "—"}</td>
            </tr>"""
        net_table = f"""
  <h2>Network Exposure</h2>
  <table>
    <thead><tr><th>IP Address</th><th>Hostname</th><th>Port Risk</th><th>Open Ports</th></tr></thead>
    <tbody>{net_rows}</tbody>
  </table>"""

    return f"""<!DOCTYPE html>
<html><head>
<meta charset="UTF-8">
<style>
  @import url('https://fonts.googleapis.com/css2?family=Lora:wght@400;600;700&family=Source+Sans+3:wght@300;400;600&display=swap');
  body {{ font-family: 'Source Sans 3', sans-serif; margin: 0; background: white; color: #1a1a1a; }}
  .cover {{ background: #1a1a1a; color: white; padding: 80px; }}
  .cover h1 {{ font-family: 'Lora', serif; font-size: 42px; margin-bottom: 10px; }}
  .cover p {{ color: #aaa; font-size: 18px; }}
  .body {{ max-width: 800px; margin: 0 auto; padding: 60px 40px; }}
  .kpis {{ display: grid; grid-template-columns: repeat(4,1fr); gap: 20px; margin: 40px 0; }}
  .kpi {{ text-align: center; padding: 30px; border-radius: 8px; color: white; }}
  .kpi .num {{ font-size: 48px; font-weight: 700; font-family: 'Lora', serif; }}
  .kpi .label {{ font-size: 14px; opacity: 0.9; text-transform: uppercase; letter-spacing: 1px; }}
  h2 {{ font-family: 'Lora', serif; font-size: 26px; border-bottom: 2px solid #1a1a1a; padding-bottom: 10px; margin: 50px 0 20px; }}
  .exec {{ line-height: 1.9; font-size: 16px; }}
  table {{ width: 100%; border-collapse: collapse; }}
  th {{ background: #1a1a1a; color: white; padding: 12px; text-align: left; font-size: 13px; text-transform: uppercase; letter-spacing: 1px; }}
  td {{ padding: 12px; border-bottom: 1px solid #e0e0e0; font-size: 14px; }}
  .footer {{ text-align: center; padding: 40px; color: #999; font-size: 13px; }}
</style>
</head><body>
<div class="cover">
  <div style="font-size:12px;letter-spacing:4px;color:#aaa;text-transform:uppercase;margin-bottom:40px">{company}</div>
  <h1>{title}</h1>
  <p>{client} &mdash; {date_generated}</p>
  <div style="margin-top:40px;font-size:12px;letter-spacing:3px;color:#C0392B;border:1px solid #C0392B;display:inline-block;padding:6px 16px">CONFIDENTIAL</div>
</div>
<div class="body">
  <h2>Risk Summary</h2>
  <div class="kpis">
    <div class="kpi" style="background:#7B0000"><div class="num">{critical}</div><div class="label">Critical</div></div>
    <div class="kpi" style="background:#C0392B"><div class="num">{high}</div><div class="label">High</div></div>
    <div class="kpi" style="background:#E67E22"><div class="num">{medium}</div><div class="label">Medium</div></div>
    <div class="kpi" style="background:#27AE60"><div class="num">{low}</div><div class="label">Low</div></div>
  </div>

  <h2>Executive Summary</h2>
  <div class="exec">{exec_summary or '<em style="color:#999">Executive summary to be added by lead pentester.</em>'}</div>

  {net_table}

  <h2>Findings Overview</h2>
  <table>
    <thead><tr><th>Severity</th><th>Finding</th><th>Tool</th><th>Target</th><th>Score</th></tr></thead>
    <tbody>{cards}</tbody>
  </table>

  <div class="footer">{company} &mdash; {date_generated} &mdash; Confidential</div>
</div>
</body></html>"""


# ════════════════════════════════════════════════════════════════════════════
# REMEDIATION TEMPLATE (imported from separate module)
# ════════════════════════════════════════════════════════════════════════════

def _load_remediation():
    """Lazy import to avoid circular issues."""
    from reports.remediation_template import generate_remediation
    return generate_remediation


# ════════════════════════════════════════════════════════════════════════════
# FINDING ENRICHMENT — add CVSS, dedup, normalise before rendering
# ════════════════════════════════════════════════════════════════════════════

def _enrich_and_sort(findings: List[dict], deduplicate: bool = True) -> List[dict]:
    """
    Run enrichment pipeline:
      1. Normalise severity strings
      2. Estimate CVSS scores
      3. Optionally deduplicate near-identical findings
      4. Sort by severity
    """
    import sys, os
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    try:
        from shared.utils import enrich_findings, deduplicate_findings
        findings = enrich_findings(findings)
        if deduplicate:
            findings, removed = deduplicate_findings(findings)
    except Exception:
        pass  # Gracefully degrade if utils unavailable

    return sorted(findings, key=lambda f: severity_score(f.get("severity", "Info")))


# ════════════════════════════════════════════════════════════════════════════
# PDF EXPORT
# ════════════════════════════════════════════════════════════════════════════

def export_pdf(html_path: str, pdf_path: Optional[str] = None) -> Optional[str]:
    """
    Convert an HTML report to PDF.
    Tries WeasyPrint first, then wkhtmltopdf, then prints a clear error.
    Returns the PDF path on success, None on failure.
    """
    if pdf_path is None:
        pdf_path = html_path.replace(".html", ".pdf")

    # WeasyPrint
    if _WEASYPRINT:
        try:
            weasyprint.HTML(filename=html_path).write_pdf(pdf_path)
            return pdf_path
        except Exception as e:
            print(f"  WeasyPrint error: {e}")

    # wkhtmltopdf fallback
    wk = shutil.which("wkhtmltopdf")
    if wk:
        result = subprocess.run(
            [wk, "--quiet", "--enable-local-file-access",
             "--margin-top", "0", "--margin-bottom", "0",
             "--margin-left", "0", "--margin-right", "0",
             html_path, pdf_path],
            capture_output=True, text=True
        )
        if result.returncode == 0:
            return pdf_path
        print(f"  wkhtmltopdf error: {result.stderr}")

    print("  ⚠ PDF export unavailable. Install WeasyPrint or wkhtmltopdf:")
    print("    pip install weasyprint --break-system-packages")
    print("    OR: apt install wkhtmltopdf")
    return None


# ════════════════════════════════════════════════════════════════════════════
# DISPATCHER
# ════════════════════════════════════════════════════════════════════════════

TEMPLATES = {
    "professional": generate_professional,
    "executive": generate_executive,
    "remediation": None,  # loaded lazily below
}


def generate_report(meta: dict, findings: List[dict], engagement: dict,
                    template: str = "professional",
                    output_path: Optional[str] = None,
                    export_pdf_flag: bool = False,
                    deduplicate: bool = True) -> str:
    """
    Main entry point. Enriches, deduplicates, sorts findings then renders.
    Pass export_pdf_flag=True to also write a PDF alongside the HTML.
    """
    enriched = _enrich_and_sort(findings, deduplicate=deduplicate)

    if template == "remediation":
        fn = _load_remediation()
    else:
        fn = TEMPLATES.get(template, generate_professional)

    rendered_html = fn(meta, enriched, engagement)

    if output_path:
        os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(rendered_html)

        if export_pdf_flag:
            export_pdf(output_path)

    return rendered_html


def pdf_available() -> bool:
    """Tell callers whether PDF export is possible."""
    return _WEASYPRINT or bool(shutil.which("wkhtmltopdf"))
