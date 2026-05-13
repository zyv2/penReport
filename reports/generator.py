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
    sev = f.get("severity", "Info")
    color = SEVERITY_COLORS.get(sev, "#999")
    tool = f.get("tool", "").upper()
    title = f.get("title", "Untitled Finding")
    desc = f.get("description", "").replace("\n", "<br>")
    host = f.get("affected_host") or f.get("host") or f.get("url") or f.get("affected_url") or ""
    rec = f.get("recommendation") or ""
    notes = f.get("pentester_notes") or ""

    extra = ""
    raw = f.get("raw_data")
    if raw and isinstance(raw, str):
        try:
            raw_dict = json.loads(raw)
            if raw_dict.get("curl_command"):
                extra += f'<div class="code-block"><strong>PoC:</strong><br><code>{raw_dict["curl_command"]}</code></div>'
            if raw_dict.get("wstg"):
                refs = ", ".join(raw_dict["wstg"])
                extra += f'<div class="reference"><strong>WSTG:</strong> {refs}</div>'
        except Exception:
            pass

    return f"""
    <div class="finding-card" id="finding-{idx}">
        <div class="finding-header" style="border-left: 5px solid {color}">
            <div class="finding-meta">
                <span class="badge" style="background:{color}">{sev}</span>
                <span class="tool-badge">{tool}</span>
                <span class="finding-id">FIND-{idx:03d}</span>
            </div>
            <h3 class="finding-title">{title}</h3>
            {f'<div class="affected"><strong>Affected:</strong> <code>{host}</code></div>' if host else ''}
        </div>
        <div class="finding-body">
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
    high = sum(1 for f in sorted_findings if f.get("severity") == "High")
    medium = sum(1 for f in sorted_findings if f.get("severity") == "Medium")
    low = sum(1 for f in sorted_findings if f.get("severity") in ("Low", "Info"))

    cards = ""
    for f in sorted_findings:
        sev = f.get("severity", "Info")
        color = SEVERITY_COLORS.get(sev, "#999")
        cards += f"""
        <tr>
            <td><span style="background:{color};color:white;padding:3px 10px;border-radius:3px;font-size:12px;font-weight:600">{sev}</span></td>
            <td>{f.get("title","")}</td>
            <td>{f.get("tool","").upper()}</td>
            <td>{f.get("affected_host") or f.get("host") or ""}</td>
        </tr>"""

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

  <h2>Findings Overview</h2>
  <table>
    <thead><tr><th>Severity</th><th>Finding</th><th>Tool</th><th>Target</th></tr></thead>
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
