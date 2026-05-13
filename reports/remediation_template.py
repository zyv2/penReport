"""
reports/remediation_template.py
Third template — engineer-facing remediation report.
Structured around fix priority, grouped by category, with CVSS context,
step-by-step remediation guidance, and a retest checklist.
"""

import json
from datetime import datetime
from typing import List

SEVERITY_COLORS = {
    "Critical": "#7B0000",
    "High":     "#C0392B",
    "Medium":   "#E67E22",
    "Low":      "#27AE60",
    "Info":     "#2980B9",
    "Information": "#2980B9",
}

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Info", "Information"]

# ── Built-in remediation advice keyed on common keywords ────────────────────
_RECS = {
    "xss":           ("Encode all output using context-aware escaping (HTML/JS/URL). Implement a strict Content-Security-Policy header. Validate and sanitise all user-supplied input server-side.", "OWASP WSTG-INPV-01"),
    "sql":           ("Use parameterised queries / prepared statements exclusively. Apply least-privilege database accounts. Enable WAF rules for SQL injection patterns.", "OWASP WSTG-INPV-05"),
    "injection":     ("Validate all input against a strict allowlist. Avoid constructing OS commands or queries from user data. Use language-level sandboxing where applicable.", "OWASP WSTG-INPV-11"),
    "csrf":          ("Implement synchronised CSRF tokens on all state-changing endpoints. Validate Origin/Referer headers. Use SameSite=Strict or SameSite=Lax cookie attribute.", "OWASP WSTG-SESS-05"),
    "directory":     ("Disable directory listing in the web server configuration (Options -Indexes for Apache, autoindex off for nginx). Audit exposed paths.", "OWASP WSTG-CONF-04"),
    "header":        ("Add missing security headers: Strict-Transport-Security, X-Content-Type-Options, X-Frame-Options, Content-Security-Policy, Referrer-Policy.", "OWASP WSTG-CONF-07"),
    "ssl":           ("Upgrade to TLS 1.2+ and disable SSLv3/TLS 1.0/1.1. Renew or replace invalid certificates. Enable HSTS.", "OWASP WSTG-CRYP-01"),
    "outdated":      ("Update the identified software component to the latest stable version. Subscribe to vendor security advisories. Maintain an asset inventory with version tracking.", "NIST SP 800-40"),
    "default":       ("Change all default credentials immediately. Audit service accounts and remove unused ones. Enforce password complexity policy.", "CIS Benchmark"),
    "upload":        ("Restrict uploaded file types to an explicit allowlist. Store uploads outside the webroot. Scan uploaded files with an antivirus engine. Rename files server-side.", "OWASP WSTG-BUSC-08"),
    "traversal":     ("Canonicalise file paths before use. Reject input containing ../ sequences. Chroot or sandbox file-access operations.", "OWASP WSTG-ATHZ-01"),
    "cors":          ("Explicitly allowlist trusted origins. Never use wildcard (*) with credentials. Validate Origin headers server-side.", "OWASP WSTG-CONF-07"),
    "rce":           ("Immediately isolate affected systems. Patch the identified vector. Apply network segmentation and least-privilege execution. Review all code that calls shell/exec functions.", "OWASP WSTG-INPV-12"),
    "jwt":           ("Verify the algorithm is explicitly set and trusted. Reject tokens with alg:none. Use RS256 with server-held private keys. Implement short expiry and token rotation.", "RFC 8725"),
    "algorithm":     ("Pin the expected JWT algorithm server-side. Validate the kid header against a trusted allowlist. Rotate signing keys on a regular schedule.", "RFC 8725"),
    "open port":     ("Close unused ports via firewall rules. Document every open port in a network baseline. Apply host-based firewall (iptables/nftables/Windows Firewall) as defence-in-depth.", "CIS Benchmark"),
    "rdp":           ("Restrict RDP access to VPN or jump-host only. Enable Network Level Authentication. Apply account lockout policy. Monitor for brute-force attempts.", "CIS Benchmark"),
    "ftp":           ("Replace FTP with SFTP or FTPS. If FTP is required, enforce TLS and restrict access by IP.", "NIST SP 800-52"),
    "telnet":        ("Disable Telnet. Replace with SSH. Apply key-based authentication and disable password login.", "CIS Benchmark"),
    "smb":           ("Disable SMBv1. Restrict SMB to internal network via firewall. Enforce signing. Monitor for lateral movement indicators.", "MS-CIFS Security"),
    "disclosure":    ("Remove stack traces and verbose error messages from production responses. Log errors server-side only. Return generic 500/404 responses.", "OWASP WSTG-ERRH-01"),
}

def _auto_recommend(title: str, description: str) -> tuple:
    """Return (recommendation_text, reference) based on keyword matching."""
    combined = (title + " " + description).lower()
    for kw, (rec, ref) in _RECS.items():
        if kw in combined:
            return rec, ref
    return "Review the finding and apply the principle of least privilege. Consult vendor documentation for patching guidance.", "OWASP Testing Guide"


def _svg_donut(findings: List[dict]) -> str:
    """Inline SVG donut chart — no JS dependency."""
    counts = {s: sum(1 for f in findings if f.get("severity") == s) for s in SEVERITY_ORDER[:4]}
    total = sum(counts.values()) or 1
    colors = {"Critical": "#7B0000", "High": "#C0392B", "Medium": "#E67E22", "Low": "#27AE60"}
    r, cx, cy = 60, 90, 90
    stroke = 28
    circumference = 3.14159 * 2 * r

    paths = []
    offset = 0
    for sev in ["Critical", "High", "Medium", "Low"]:
        n = counts[sev]
        if n == 0:
            continue
        frac = n / total
        dash = frac * circumference
        paths.append(
            f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="none" '
            f'stroke="{colors[sev]}" stroke-width="{stroke}" '
            f'stroke-dasharray="{dash:.2f} {circumference:.2f}" '
            f'stroke-dashoffset="{-offset:.2f}" transform="rotate(-90 {cx} {cy})"/>'
        )
        offset += dash

    legend = ""
    for i, sev in enumerate(["Critical", "High", "Medium", "Low"]):
        n = counts[sev]
        y = 20 + i * 22
        legend += (
            f'<rect x="195" y="{y}" width="12" height="12" rx="2" fill="{colors[sev]}"/>'
            f'<text x="212" y="{y+10}" font-size="12" fill="#333" font-family="IBM Plex Sans,sans-serif">'
            f'{sev}: {n}</text>'
        )

    return f"""<svg viewBox="0 0 320 180" xmlns="http://www.w3.org/2000/svg" style="max-width:320px;display:block;margin:0 auto">
  <circle cx="{cx}" cy="{cy}" r="{r}" fill="none" stroke="#f0f0f0" stroke-width="{stroke}"/>
  {''.join(paths)}
  <text x="{cx}" y="{cy+5}" text-anchor="middle" font-size="22" font-weight="700"
        fill="#1a1a1a" font-family="IBM Plex Mono,monospace">{total}</text>
  <text x="{cx}" y="{cy+20}" text-anchor="middle" font-size="10" fill="#888"
        font-family="IBM Plex Sans,sans-serif">FINDINGS</text>
  {legend}
</svg>"""


def _priority_matrix(findings: List[dict]) -> str:
    """Simple effort/impact table for remediation prioritisation."""
    effort_map = {
        "Critical": ("Immediate", "Hours"),
        "High":     ("Short-term", "Days"),
        "Medium":   ("Planned",   "Weeks"),
        "Low":      ("Backlog",   "Months"),
    }
    rows = ""
    for f in findings:
        sev = f.get("severity", "Info")
        if sev not in effort_map:
            continue
        priority, timeframe = effort_map[sev]
        color = SEVERITY_COLORS[sev]
        host = f.get("affected_host") or f.get("affected_url") or f.get("host") or "—"
        rows += f"""
        <tr>
          <td><span class="badge" style="background:{color};color:#fff;padding:2px 8px;border-radius:3px;font-size:11px;font-weight:700">{sev}</span></td>
          <td>{f.get("title","")}</td>
          <td style="color:#555;font-size:13px">{host}</td>
          <td style="font-weight:600;color:#333">{priority}</td>
          <td style="color:#555;font-size:13px">{timeframe}</td>
          <td class="retest-check">☐</td>
        </tr>"""
    return f"""
    <table class="priority-table">
      <thead>
        <tr><th>Severity</th><th>Finding</th><th>Affected Host</th><th>Fix Priority</th><th>Est. Effort</th><th>Retested</th></tr>
      </thead>
      <tbody>{rows}</tbody>
    </table>"""


def _remediation_card(f: dict, idx: int) -> str:
    sev = f.get("severity", "Info")
    color = SEVERITY_COLORS.get(sev, "#999")
    title = f.get("title", "Untitled")
    desc = (f.get("description") or "").replace("\n", "<br>")
    host = f.get("affected_host") or f.get("affected_url") or f.get("host") or ""
    tool = f.get("tool", "").upper()

    # CVSS — use pre-computed value or estimate on the fly
    cvss_score  = f.get("cvss_score")
    cvss_vector = f.get("cvss_vector", "")
    if not cvss_score:
        try:
            from shared.utils import estimate_cvss
            cvss_score, cvss_vector = estimate_cvss(title, f.get("description", ""))
        except Exception:
            cvss_score, cvss_vector = 0.0, ""

    cvss_color = "#7B0000" if cvss_score >= 9 else "#C0392B" if cvss_score >= 7 \
                 else "#E67E22" if cvss_score >= 4 else "#27AE60"
    cvss_html = ""
    if cvss_score:
        cvss_html = f"""<div style="margin-bottom:14px;padding:10px 14px;background:#F7FAFC;border:1px solid #E2E8F0;border-radius:4px;display:flex;align-items:center;gap:16px">
          <span style="font-size:22px;font-weight:800;font-family:'IBM Plex Mono',monospace;color:{cvss_color}">
            {cvss_score:.1f}
          </span>
          <div>
            <div style="font-size:10px;text-transform:uppercase;letter-spacing:2px;color:#718096;margin-bottom:2px">CVSSv3.1 Base Score</div>
            <code style="font-size:11px;color:#4A5568">{cvss_vector}</code>
          </div>
        </div>"""

    # Get or auto-generate recommendation
    existing_rec = f.get("recommendation") or ""
    auto_rec, ref = _auto_recommend(title, desc)
    rec = existing_rec if existing_rec else auto_rec

    # Parse raw_data for extra context
    poc = wstg = http_req = curl = ""
    raw = f.get("raw_data")
    if raw and isinstance(raw, str):
        try:
            rd = json.loads(raw)
            poc = rd.get("curl_command", "")
            wstg_list = rd.get("wstg", [])
            wstg = ", ".join(wstg_list) if wstg_list else ""
            http_req = rd.get("http_request", "")
            if not ref and wstg:
                ref = wstg
        except Exception:
            pass

    steps_html = ""
    if "xss" in (title + desc).lower():
        steps = ["Reproduce the XSS in a browser or with curl", "Identify all input vectors that reflect the payload", "Apply output encoding at every injection point", "Add/tighten the Content-Security-Policy header", "Verify fix by re-running the scan"]
    elif "sql" in (title + desc).lower():
        steps = ["Reproduce the injection with a safe payload (e.g. ' OR '1'='1)", "Locate the vulnerable query in source code", "Rewrite using parameterised queries / ORM", "Run DAST scan to verify remediation", "Update WAF rules as secondary control"]
    elif "jwt" in (title + desc).lower():
        steps = ["Reproduce the bypass using jwt_tool", "Locate JWT validation code", "Pin the accepted algorithm server-side", "Regenerate signing keys and rotate secrets", "Re-run jwt_tool to confirm fix"]
    else:
        steps = ["Reproduce the finding to confirm validity", "Identify the root cause in code or configuration", "Apply the recommended fix", "Test in a staging environment", "Re-run the relevant scan to verify"]

    for i, step in enumerate(steps, 1):
        steps_html += f'<li class="step"><span class="step-num">{i}</span>{step}</li>'

    return f"""
<div class="rem-card" id="rem-{idx}">
  <div class="rem-header" style="border-left:5px solid {color}">
    <div class="rem-meta">
      <span class="badge" style="background:{color};color:#fff">{sev}</span>
      <span class="tool-tag">{tool}</span>
      <code class="rem-id">REM-{idx:03d}</code>
    </div>
    <h3>{title}</h3>
    {f'<div class="rem-host">Target: <code>{host}</code></div>' if host else ''}
  </div>
  <div class="rem-body">
    {cvss_html}
    <div class="rem-grid">
      <div>
        <h4 class="rem-label">Vulnerability Description</h4>
        <p>{desc or "See raw tool output."}</p>

        {f'<h4 class="rem-label" style="margin-top:16px">Proof of Concept</h4><pre class="code-pre">{poc}</pre>' if poc else ''}
        {f'<h4 class="rem-label" style="margin-top:16px">HTTP Request</h4><pre class="code-pre">{http_req[:600]}</pre>' if http_req else ''}
      </div>
      <div>
        <h4 class="rem-label">Recommended Fix</h4>
        <div class="rec-box">{rec}</div>

        <h4 class="rem-label" style="margin-top:20px">Remediation Steps</h4>
        <ol class="steps">{steps_html}</ol>

        <div class="ref-row">
          <span class="ref-label">Reference:</span>
          <span class="ref-val">{ref}</span>
        </div>
      </div>
    </div>
    <div class="notes-area">
      <span class="notes-label">Developer Notes (editable on print)</span>
      <div class="notes-line"></div><div class="notes-line"></div><div class="notes-line"></div>
    </div>
    <div class="retest-footer">
      <span>Retest Status:</span>
      <label><input type="checkbox"> Fixed</label>
      <label><input type="checkbox"> Partially Fixed</label>
      <label><input type="checkbox"> Not Fixed</label>
      <span style="margin-left:20px">Retest Date: _______________</span>
      <span style="margin-left:20px">Verified by: _______________</span>
    </div>
  </div>
</div>"""


def generate_remediation(meta: dict, findings: List[dict], engagement: dict) -> str:
    company = meta.get("company", "Security Firm")
    lead = meta.get("lead_pentester", "Lead Pentester")
    team = meta.get("team", [])
    client = engagement.get("client_name", "Client")
    title = engagement.get("title", "Remediation Report")
    scope = engagement.get("scope", "")
    start_date = engagement.get("start_date", "")
    end_date = engagement.get("end_date", "")
    pentest_type = engagement.get("pentest_type", "Web Application")
    exec_summary = meta.get("executive_summary", "")
    date_generated = datetime.now().strftime("%B %d, %Y")

    sev_order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    sorted_findings = sorted(findings, key=lambda f: sev_order.get(f.get("severity", "Info"), 4))

    donut = _svg_donut(sorted_findings)
    matrix = _priority_matrix(sorted_findings)
    cards = "\n".join(_remediation_card(f, i + 1) for i, f in enumerate(sorted_findings))
    team_html = " &bull; ".join(team) if team else "N/A"

    counts = {s: sum(1 for f in sorted_findings if f.get("severity") == s) for s in SEVERITY_ORDER}
    total = len(sorted_findings)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Remediation Report — {client}</title>
<style>
@import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Sans:wght@300;400;500;600;700&family=IBM+Plex+Mono:wght@400;500&display=swap');

:root {{
  --page-bg: #F8F9FA;
  --white: #FFFFFF;
  --ink: #1A202C;
  --ink-2: #4A5568;
  --ink-3: #718096;
  --border: #E2E8F0;
  --accent: #2B6CB0;
  --accent-light: #EBF4FF;
  --critical: #7B0000; --high: #C0392B; --medium: #E67E22; --low: #27AE60;
}}

* {{ box-sizing: border-box; margin: 0; padding: 0; }}
body {{ font-family: 'IBM Plex Sans', sans-serif; background: var(--page-bg); color: var(--ink); line-height: 1.6; }}

/* ── Cover ── */
.cover {{
  background: var(--ink); color: white;
  min-height: 100vh; display: flex; flex-direction: column; justify-content: space-between;
  padding: 0; page-break-after: always; position: relative; overflow: hidden;
}}
.cover-accent-bar {{ height: 8px; background: linear-gradient(90deg, #7B0000, #C0392B, #E67E22, #27AE60); }}
.cover-body {{ padding: 80px; flex: 1; display: flex; flex-direction: column; justify-content: center; }}
.cover-eyebrow {{ font-size: 11px; letter-spacing: 4px; text-transform: uppercase; color: #aaa; margin-bottom: 40px; }}
.cover-h1 {{ font-size: 48px; font-weight: 700; line-height: 1.1; margin-bottom: 16px; }}
.cover-sub {{ font-size: 18px; color: #aaa; margin-bottom: 60px; }}
.cover-pills {{ display: flex; gap: 12px; flex-wrap: wrap; margin-bottom: 60px; }}
.cover-pill {{ padding: 4px 14px; border: 1px solid #444; border-radius: 20px; font-size: 13px; color: #ccc; }}
.cover-sev-grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 0; max-width: 480px; }}
.cover-sev-cell {{ padding: 16px 20px; }}
.cover-sev-cell .n {{ font-size: 36px; font-weight: 700; font-family: 'IBM Plex Mono', monospace; }}
.cover-sev-cell .l {{ font-size: 11px; letter-spacing: 2px; text-transform: uppercase; margin-top: 2px; opacity: 0.8; }}
.cover-footer {{ padding: 24px 80px; border-top: 1px solid #333; display: flex; justify-content: space-between; align-items: center; font-size: 13px; color: #888; }}
.cover-confidential {{ color: #C0392B; border: 1px solid #C0392B; padding: 4px 14px; font-size: 11px; letter-spacing: 3px; text-transform: uppercase; }}

/* ── Layout ── */
.container {{ max-width: 960px; margin: 0 auto; padding: 48px 24px; }}
.page-break {{ page-break-before: always; padding-top: 40px; }}

/* ── Section headers ── */
.sec-header {{
  display: flex; align-items: baseline; gap: 12px;
  margin: 48px 0 24px; padding-bottom: 12px;
  border-bottom: 2px solid var(--ink);
}}
.sec-num {{ font-family: 'IBM Plex Mono', monospace; font-size: 13px; color: var(--accent); font-weight: 500; }}
.sec-title {{ font-size: 22px; font-weight: 700; }}

/* ── Metadata table ── */
.meta-table {{ width: 100%; border-collapse: collapse; background: white; border: 1px solid var(--border); border-radius: 6px; overflow: hidden; margin-bottom: 24px; }}
.meta-table td {{ padding: 12px 20px; border-bottom: 1px solid var(--border); font-size: 14px; }}
.meta-table td:first-child {{ font-weight: 600; width: 30%; background: #FAFBFC; color: var(--ink-2); }}
.meta-table tr:last-child td {{ border-bottom: none; }}

/* ── Executive box ── */
.exec-box {{ background: white; border: 1px solid var(--border); border-left: 4px solid var(--accent); border-radius: 6px; padding: 24px 28px; line-height: 1.9; font-size: 15px; margin-bottom: 24px; }}

/* ── Risk overview ── */
.risk-overview {{ display: grid; grid-template-columns: 280px 1fr; gap: 24px; align-items: start; margin-bottom: 24px; }}
.risk-counts {{ background: white; border: 1px solid var(--border); border-radius: 6px; padding: 20px; }}
.risk-count-row {{ display: flex; align-items: center; justify-content: space-between; padding: 10px 0; border-bottom: 1px solid var(--border); }}
.risk-count-row:last-child {{ border-bottom: none; }}
.risk-count-row .sev-label {{ font-weight: 600; font-size: 14px; }}
.risk-count-row .sev-n {{ font-family: 'IBM Plex Mono', monospace; font-size: 22px; font-weight: 700; }}

/* ── Priority matrix ── */
.priority-table {{ width: 100%; border-collapse: collapse; background: white; border: 1px solid var(--border); border-radius: 6px; overflow: hidden; font-size: 13px; margin-bottom: 24px; }}
.priority-table th {{ background: var(--ink); color: white; padding: 10px 14px; text-align: left; font-size: 11px; letter-spacing: 1.5px; text-transform: uppercase; }}
.priority-table td {{ padding: 11px 14px; border-bottom: 1px solid var(--border); }}
.priority-table tr:last-child td {{ border-bottom: none; }}
.priority-table tr:hover td {{ background: #F7FAFC; }}
.retest-check {{ font-size: 18px; }}
.badge {{ display: inline-block; padding: 2px 8px; border-radius: 3px; font-size: 11px; font-weight: 700; letter-spacing: 0.5px; }}

/* ── Remediation cards ── */
.rem-card {{ background: white; border: 1px solid var(--border); border-radius: 6px; overflow: hidden; margin-bottom: 28px; page-break-inside: avoid; }}
.rem-header {{ padding: 18px 24px; background: #FAFBFC; }}
.rem-meta {{ display: flex; align-items: center; gap: 10px; margin-bottom: 8px; }}
.rem-id {{ font-family: 'IBM Plex Mono', monospace; font-size: 11px; color: var(--ink-3); }}
.tool-tag {{ background: var(--ink); color: white; font-size: 10px; padding: 2px 8px; border-radius: 3px; font-family: 'IBM Plex Mono', monospace; }}
.rem-host {{ margin-top: 6px; font-size: 13px; color: var(--ink-2); }}
.rem-host code {{ background: #EDF2F7; padding: 1px 6px; border-radius: 3px; font-family: 'IBM Plex Mono', monospace; }}
.rem-body {{ padding: 24px; }}
.rem-grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 24px; margin-bottom: 20px; }}
.rem-label {{ font-size: 11px; font-weight: 700; letter-spacing: 2px; text-transform: uppercase; color: var(--ink-3); margin-bottom: 8px; }}
.rec-box {{ background: var(--accent-light); border: 1px solid #BEE3F8; border-radius: 4px; padding: 14px; font-size: 14px; line-height: 1.7; color: #2C5282; }}
.steps {{ list-style: none; padding: 0; }}
.step {{ display: flex; gap: 10px; align-items: flex-start; margin-bottom: 8px; font-size: 13px; }}
.step-num {{ background: var(--accent); color: white; border-radius: 50%; width: 20px; height: 20px; display: flex; align-items: center; justify-content: center; font-size: 11px; font-weight: 700; flex-shrink: 0; margin-top: 1px; }}
.ref-row {{ margin-top: 14px; font-size: 12px; color: var(--ink-3); }}
.ref-label {{ font-weight: 600; margin-right: 6px; }}
.code-pre {{ background: #1A202C; color: #68D391; border-radius: 4px; padding: 12px; font-family: 'IBM Plex Mono', monospace; font-size: 12px; overflow-x: auto; white-space: pre-wrap; word-break: break-all; }}

/* ── Notes & retest ── */
.notes-area {{ border-top: 1px dashed var(--border); padding-top: 14px; margin-bottom: 12px; }}
.notes-label {{ font-size: 11px; letter-spacing: 1px; text-transform: uppercase; color: var(--ink-3); display: block; margin-bottom: 10px; }}
.notes-line {{ border-bottom: 1px solid #E2E8F0; height: 28px; margin-bottom: 4px; }}
.retest-footer {{ display: flex; align-items: center; gap: 20px; font-size: 13px; color: var(--ink-2); flex-wrap: wrap; border-top: 1px solid var(--border); padding-top: 14px; }}
.retest-footer label {{ display: flex; align-items: center; gap: 6px; cursor: pointer; }}
.retest-footer input {{ width: auto; }}

/* ── Appendix ── */
.appendix-box {{ background: white; border: 1px solid var(--border); border-radius: 6px; padding: 24px; margin-bottom: 20px; font-size: 14px; }}
.appendix-box h4 {{ font-size: 15px; font-weight: 700; margin-bottom: 12px; }}
.appendix-box ul {{ padding-left: 20px; line-height: 2; }}
.appendix-box p {{ line-height: 1.8; color: var(--ink-2); }}

/* ── Footer ── */
.doc-footer {{ text-align: center; padding: 40px; color: var(--ink-3); font-size: 12px; border-top: 1px solid var(--border); margin-top: 60px; }}

@media print {{
  .cover {{ page-break-after: always; min-height: 100vh; }}
  .page-break {{ page-break-before: always; }}
  body {{ background: white; }}
  .rem-card {{ page-break-inside: avoid; }}
}}
</style>
</head>
<body>

<!-- ══ COVER PAGE ══════════════════════════════════════════════════════════ -->
<div class="cover">
  <div class="cover-accent-bar"></div>
  <div class="cover-body">
    <div class="cover-eyebrow">{company} &mdash; Confidential Security Document</div>
    <div class="cover-h1">Remediation<br>Report</div>
    <div class="cover-sub">{client} &mdash; {pentest_type}</div>
    <div class="cover-pills">
      <span class="cover-pill">Testing period: {start_date} → {end_date}</span>
      <span class="cover-pill">Lead: {lead}</span>
      <span class="cover-pill">Generated: {date_generated}</span>
    </div>
    <div class="cover-sev-grid">
      <div class="cover-sev-cell" style="background:#7B0000">
        <div class="n">{counts.get("Critical",0)}</div><div class="l">Critical</div></div>
      <div class="cover-sev-cell" style="background:#C0392B">
        <div class="n">{counts.get("High",0)}</div><div class="l">High</div></div>
      <div class="cover-sev-cell" style="background:#E67E22">
        <div class="n">{counts.get("Medium",0)}</div><div class="l">Medium</div></div>
      <div class="cover-sev-cell" style="background:#27AE60">
        <div class="n">{counts.get("Low",0)}</div><div class="l">Low</div></div>
    </div>
  </div>
  <div class="cover-footer">
    <span>{title}</span>
    <span class="cover-confidential">Confidential</span>
  </div>
</div>

<div class="container">

  <!-- ══ 01 ENGAGEMENT DETAILS ══════════════════════════════════════════════ -->
  <div class="sec-header"><span class="sec-num">01</span><span class="sec-title">Engagement Details</span></div>
  <table class="meta-table">
    <tr><td>Client</td><td>{client}</td></tr>
    <tr><td>Assessment Title</td><td>{title}</td></tr>
    <tr><td>Assessment Type</td><td>{pentest_type}</td></tr>
    <tr><td>Scope</td><td>{scope or "As per Rules of Engagement"}</td></tr>
    <tr><td>Testing Period</td><td>{start_date} — {end_date}</td></tr>
    <tr><td>Report Date</td><td>{date_generated}</td></tr>
    <tr><td>Lead Pentester</td><td>{lead}</td></tr>
    <tr><td>Team</td><td>{team_html}</td></tr>
    <tr><td>Prepared by</td><td>{company}</td></tr>
    <tr><td>Total Findings</td><td><strong>{total}</strong></td></tr>
  </table>

  <!-- ══ 02 EXECUTIVE SUMMARY ═══════════════════════════════════════════════ -->
  <div class="sec-header"><span class="sec-num">02</span><span class="sec-title">Executive Summary</span></div>
  <div class="exec-box">
    {exec_summary if exec_summary else f"""
    <p>This remediation report documents {total} security finding(s) identified during the {pentest_type.lower()} assessment
    of {client}. Each finding below includes a description, proof-of-concept reference, step-by-step remediation guidance,
    and a retest checklist for the development and operations teams.</p>
    <p style="margin-top:12px">Findings are ordered by severity. Critical and High findings should be remediated
    immediately. Medium findings should be addressed within the next sprint cycle. Low findings may be scheduled
    for the backlog.</p>
    """}
  </div>

  <!-- ══ 03 RISK OVERVIEW ════════════════════════════════════════════════════ -->
  <div class="sec-header"><span class="sec-num">03</span><span class="sec-title">Risk Overview</span></div>
  <div class="risk-overview">
    <div>{donut}</div>
    <div class="risk-counts">
      {"".join(f'''<div class="risk-count-row">
        <span class="sev-label" style="color:{SEVERITY_COLORS[s]}">{s}</span>
        <span class="sev-n" style="color:{SEVERITY_COLORS[s]}">{counts.get(s,0)}</span>
      </div>''' for s in ["Critical","High","Medium","Low"] if counts.get(s,0) > 0)}
    </div>
  </div>

  <!-- ══ 04 REMEDIATION PRIORITY MATRIX ════════════════════════════════════ -->
  <div class="sec-header"><span class="sec-num">04</span><span class="sec-title">Remediation Priority Matrix</span></div>
  <p style="color:var(--ink-2);margin-bottom:16px;font-size:14px">Use this table as a tracking checklist. Check the "Retested" column once a fix has been verified.</p>
  {matrix}

  <!-- ══ 05 DETAILED REMEDIATION GUIDANCE ══════════════════════════════════ -->
  <div class="sec-header page-break"><span class="sec-num">05</span><span class="sec-title">Detailed Remediation Guidance</span></div>
  {cards if cards else '<p style="color:#999">No findings available.</p>'}

  <!-- ══ 06 APPENDIX ════════════════════════════════════════════════════════ -->
  <div class="sec-header page-break"><span class="sec-num">06</span><span class="sec-title">Appendix</span></div>
  <div class="appendix-box">
    <h4>A. Tools Used</h4>
    <ul>
      <li><strong>nmap</strong> — Network port scanning and service fingerprinting</li>
      <li><strong>nikto</strong> — Web server misconfiguration and vulnerability scanning</li>
      <li><strong>wapiti</strong> — Web application black-box vulnerability scanner</li>
      <li><strong>w3af</strong> — Web application attack and audit framework</li>
      <li><strong>jwt_tool</strong> — JSON Web Token analysis and bypass testing</li>
    </ul>
  </div>
  <div class="appendix-box">
    <h4>B. Testing Standards &amp; References</h4>
    <ul>
      <li>OWASP Web Security Testing Guide (WSTG) v4.2</li>
      <li>PTES — Penetration Testing Execution Standard</li>
      <li>NIST SP 800-115 — Technical Guide to Information Security Testing</li>
      <li>CVSSv3.1 — Common Vulnerability Scoring System</li>
      <li>CIS Benchmarks — Center for Internet Security</li>
      <li>RFC 8725 — JSON Web Token Best Current Practices</li>
    </ul>
  </div>
  <div class="appendix-box">
    <h4>C. Disclaimer</h4>
    <p>This report is intended solely for the use of the named client. The findings represent the state of the target systems at the time of testing and may not reflect changes made after the assessment period. {company} assumes no liability for actions taken or not taken based on this report.</p>
  </div>

  <div class="doc-footer">
    {company} &mdash; {client} &mdash; {date_generated} &mdash; CONFIDENTIAL<br>
    This document contains sensitive security information. Distribute only on a need-to-know basis.
  </div>

</div>
</body>
</html>"""
