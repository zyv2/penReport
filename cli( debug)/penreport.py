#!/usr/bin/env python3
"""
penreport — CLI Pentesting Report Generator
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

USAGE EXAMPLES:
  # Pipe tool output directly
  nmap -sV 192.168.1.0/24 | penreport import --tool nmap --engagement 1
  nikto -h http://target.com | penreport import --tool nikto --engagement 1
  python3 jwt_tool.py <token> -M pb | penreport import --tool jwt_tool --engagement 1

  # Import from file
  penreport import --tool wapiti --file report.json --engagement 1
  penreport import --tool nmap --file scan.xml --engagement 1

  # Workflow
  penreport client new
  penreport engagement new --client 1
  penreport import --tool nmap --file scan.xml --engagement 1
  penreport findings list --engagement 1
  penreport findings edit --id 3
  penreport report generate --engagement 1 --template professional
  penreport retest --client 1
"""

import sys
import os
import argparse
import json
import subprocess
import tempfile
from datetime import datetime

# Ensure local modules are importable when invoked as a script
_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _ROOT)

from db.database import (
    init_db, create_client, list_clients, get_client,
    create_engagement, list_engagements, get_engagement, update_engagement_status,
    add_finding, get_findings, update_finding, delete_finding,
    store_raw_scan, get_raw_scans, get_engagement_stats,
    save_report_record, list_reports, get_open_findings_for_retest
)
from db.migrations import migrate
from parsers import parse_output, auto_detect_tool
from reports.generator import generate_report, TEMPLATES
from shared.config import load as load_cfg, save as save_cfg, set_key as cfg_set, show as cfg_show
from shared.exporter import export_findings, FORMATS as EXPORT_FORMATS

REPORTS_DIR = os.path.expanduser("~/.penreport/reports")
EXPORTS_DIR = os.path.expanduser("~/.penreport/exports")

# ── Helpers ───────────────────────────────────────────────────────────────────

def color(text, code):
    return f"\033[{code}m{text}\033[0m"

def red(t): return color(t, "31")
def green(t): return color(t, "32")
def yellow(t): return color(t, "33")
def cyan(t): return color(t, "36")
def bold(t): return color(t, "1")
def dim(t): return color(t, "2")

SEV_COLORS = {
    "Critical": red, "High": red,
    "Medium": yellow, "Low": green, "Info": cyan, "Information": cyan
}

def sev_colored(s):
    fn = SEV_COLORS.get(s, dim)
    return fn(f"[{s}]")


def prompt(msg, default=None):
    if default:
        val = input(f"  {msg} [{default}]: ").strip()
        return val or default
    else:
        val = input(f"  {msg}: ").strip()
        return val


def print_header(title):
    print()
    print(bold(f"  ━━ {title} ━━"))
    print()


def print_table(headers, rows, widths=None):
    if not widths:
        widths = [max(len(str(r[i])) for r in ([headers] + rows)) + 2 for i in range(len(headers))]
    header_row = "  " + "  ".join(h.ljust(widths[i]) for i, h in enumerate(headers))
    print(bold(header_row))
    print("  " + "─" * (sum(widths) + 2 * len(widths)))
    for row in rows:
        print("  " + "  ".join(str(row[i]).ljust(widths[i]) for i in range(len(row))))


# ── IMPORT command ─────────────────────────────────────────────────────────────

def cmd_import(args):
    engagement_id = args.engagement

    if not get_engagement(engagement_id):
        print(red(f"  ✗ Engagement #{engagement_id} not found. Run: penreport engagement new"))
        sys.exit(1)

    # Read content from stdin (pipe) or file
    if not sys.stdin.isatty():
        print(dim("  ← Reading from stdin (pipe)..."))
        raw_content = sys.stdin.read()
    elif args.file:
        if not os.path.exists(args.file):
            print(red(f"  ✗ File not found: {args.file}"))
            sys.exit(1)
        with open(args.file) as f:
            raw_content = f.read()
        print(dim(f"  ← Reading from file: {args.file}"))
    else:
        print(red("  ✗ Provide input via pipe or --file <path>"))
        sys.exit(1)

    # Auto-detect or use specified tool
    tool = args.tool if args.tool != "auto" else auto_detect_tool(raw_content)
    if tool == "unknown":
        print(yellow("  ⚠ Could not auto-detect tool. Use --tool <name>"))
        tool = prompt("Tool name (nmap/nikto/wapiti/w3af/jwt_tool)", "nmap")

    print(f"  Tool: {bold(tool)}")
    result = parse_output(raw_content, tool)
    findings = result.get("raw_findings", [])
    summary = result.get("summary", {})

    if not findings:
        print(yellow("  ⚠ No findings extracted from output."))
        return

    print(f"  Parsed {bold(str(len(findings)))} findings")
    if summary:
        print(f"  Summary: {json.dumps(summary, indent=2)}")

    # Store raw scan
    store_raw_scan(engagement_id, tool, raw_content, result)

    # Add findings to DB
    added = 0
    for f in findings:
        add_finding(engagement_id, f)
        added += 1

    print(green(f"  ✔ {added} findings imported into engagement #{engagement_id}"))
    print(dim(f"  Run: penreport findings list --engagement {engagement_id}"))


# ── CLIENT commands ────────────────────────────────────────────────────────────

def cmd_client_new(args):
    print_header("New Client")
    name = prompt("Client organization name")
    industry = prompt("Industry", "Technology")
    contact = prompt("Primary contact name")
    email = prompt("Contact email")

    cid = create_client(name, industry, contact, email)
    print(green(f"\n  ✔ Client created with ID: {cid}"))
    print(dim(f"  Run: penreport engagement new --client {cid}"))


def cmd_client_list(args):
    clients = list_clients()
    print_header("Clients")
    if not clients:
        print(dim("  No clients yet. Run: penreport client new"))
        return
    rows = [(c["id"], c["name"], c["industry"] or "—", c["contact"] or "—", c["created_at"][:10])
            for c in clients]
    print_table(["ID", "Name", "Industry", "Contact", "Created"], rows, [6, 30, 20, 20, 12])


# ── ENGAGEMENT commands ────────────────────────────────────────────────────────

def cmd_engagement_new(args):
    print_header("New Engagement")

    if args.client:
        client_id = args.client
        client = get_client(client_id)
        if not client:
            print(red(f"  ✗ Client #{client_id} not found"))
            sys.exit(1)
        print(f"  Client: {bold(client['name'])}")
    else:
        clients = list_clients()
        if not clients:
            print(red("  ✗ No clients found. Run: penreport client new"))
            sys.exit(1)
        print_table(["ID", "Name"], [(c["id"], c["name"]) for c in clients], [6, 40])
        client_id = int(prompt("\n  Select client ID"))

    title = prompt("Engagement title", "Web Application Penetration Test")
    scope = prompt("Scope (URLs/IPs/ranges)")
    pentest_type = prompt("Assessment type (Web/Network/Mobile/API)", "Web Application")
    start_date = prompt("Start date (YYYY-MM-DD)", datetime.now().strftime("%Y-%m-%d"))
    end_date = prompt("End date (YYYY-MM-DD)", "")

    eid = create_engagement(client_id, title, scope, start_date, end_date, pentest_type)
    print(green(f"\n  ✔ Engagement created with ID: {eid}"))
    print(dim(f"  Import scans: nmap ... | penreport import --engagement {eid} --tool nmap"))


def cmd_engagement_list(args):
    engagements = list_engagements(args.client)
    print_header("Engagements")
    if not engagements:
        print(dim("  No engagements yet."))
        return
    rows = [(e["id"], e["title"][:35], e["client_name"], e["pentest_type"], e["status"], e["start_date"])
            for e in engagements]
    print_table(["ID", "Title", "Client", "Type", "Status", "Start"], rows, [6, 37, 25, 18, 14, 12])


# ── FINDINGS commands ──────────────────────────────────────────────────────────

def cmd_findings_list(args):
    findings = get_findings(args.engagement)

    # Apply filters
    if getattr(args, "severity", None):
        findings = [f for f in findings if f["severity"] == args.severity]
    if getattr(args, "tool", None):
        findings = [f for f in findings if f["tool"] == args.tool]
    if getattr(args, "status", None):
        findings = [f for f in findings if f.get("status") == args.status]

    stats = get_engagement_stats(args.engagement)
    print_header(f"Findings — Engagement #{args.engagement}")

    # Stats bar
    print(f"  Total: {bold(str(stats['total_findings']))}  |  ", end="")
    for sev in ["Critical", "High", "Medium", "Low"]:
        cnt = stats["by_severity"].get(sev, 0)
        if cnt > 0:
            print(f"{sev_colored(sev)} {cnt}  ", end="")
    print("\n")

    if not findings:
        print(dim("  No findings match the current filters."))
        return

    rows = [(f["id"], sev_colored(f["severity"]), f["title"][:45],
             f["tool"], f.get("status", "Open"))
            for f in findings]
    print_table(["ID", "Severity      ", "Title", "Tool", "Status"],
                rows, [6, 16, 47, 12, 12])


def cmd_findings_edit(args):
    """Interactively edit a finding to add recommendation and notes."""
    from db.database import get_connection
    conn = get_connection()
    row = conn.execute("SELECT * FROM findings WHERE id=?", (args.id,)).fetchone()
    conn.close()

    if not row:
        print(red(f"  ✗ Finding #{args.id} not found"))
        sys.exit(1)

    f = dict(row)
    print_header(f"Edit Finding #{args.id}: {f['title']}")
    print(f"  Severity:    {sev_colored(f['severity'])}")
    print(f"  Tool:        {f['tool']}")
    print(f"  Description: {f['description'][:120]}...")
    print()

    print(bold("  (Press Enter to keep current value)"))
    print()

    updates = {}
    new_title = prompt("Title", f["title"])
    if new_title != f["title"]:
        updates["title"] = new_title

    new_sev = prompt("Severity (Critical/High/Medium/Low/Info)", f["severity"])
    if new_sev != f["severity"]:
        updates["severity"] = new_sev

    print(f"  Current recommendation: {dim(f['recommendation'] or 'None')}")
    new_rec = input("  Recommendation (leave blank to keep): ").strip()
    if new_rec:
        updates["recommendation"] = new_rec

    new_status = prompt("Status (Open/Closed/Accepted)", f["status"] or "Open")
    if new_status != f.get("status"):
        updates["status"] = new_status

    if updates:
        update_finding(args.id, updates)
        print(green(f"\n  ✔ Finding #{args.id} updated"))
    else:
        print(dim("  No changes made."))


def cmd_findings_delete(args):
    confirm = input(f"  Delete finding #{args.id}? [y/N]: ")
    if confirm.lower() == "y":
        delete_finding(args.id)
        print(green(f"  ✔ Finding #{args.id} deleted"))


# ── REPORT commands ────────────────────────────────────────────────────────────

def cmd_report_generate(args):
    engagement_id = args.engagement
    engagement = get_engagement(engagement_id)

    if not engagement:
        print(red(f"  ✗ Engagement #{engagement_id} not found"))
        sys.exit(1)

    print_header(f"Generate Report — {engagement['title']}")

    # Choose template
    templates_available = ["professional", "executive", "remediation"]
    print(f"  Templates:")
    print(dim("    professional — Full technical report (cover page, TOC, findings)"))
    print(dim("    executive    — Management KPI dashboard"))
    print(dim("    remediation  — Developer fix guide (CVSS, step-by-step, retest checklist)"))
    template = prompt("Template", args.template or "professional")
    if template not in templates_available:
        template = "professional"

    # Gather metadata
    print()
    print(bold("  Report Metadata"))
    company    = prompt("Pentesting company name", "SecureOps Ltd")
    lead       = prompt("Lead pentester name")
    team_raw   = prompt("Team members (comma-separated, Enter to skip)")
    team       = [t.strip() for t in team_raw.split(",") if t.strip()] if team_raw else []

    exec_summary = ""
    if prompt("Add executive summary now? (y/n)", "y").lower() == "y":
        print("  Type summary, then enter a lone '.' to finish:")
        lines = []
        while True:
            line = input("  > ")
            if line.strip() == ".":
                break
            lines.append(line)
        exec_summary = "\n".join(lines)

    deduplicate    = not getattr(args, "no_dedup", False)
    export_pdf_flag = getattr(args, "pdf", False)

    meta = {
        "company":          company,
        "lead_pentester":   lead,
        "team":             team,
        "executive_summary": exec_summary,
        "template":         template,
    }

    findings = get_findings(engagement_id)
    print(f"\n  Findings loaded: {bold(str(len(findings)))}")
    print(dim(f"  Deduplication: {'enabled' if deduplicate else 'disabled'}"))
    print(dim(f"  PDF export:    {'enabled' if export_pdf_flag else 'disabled'}"))
    print(f"  Rendering {bold(template)} report...")

    os.makedirs(REPORTS_DIR, exist_ok=True)
    filename    = f"report_{engagement_id}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
    output_path = os.path.join(REPORTS_DIR, filename)

    generate_report(meta, findings, dict(engagement), template, output_path,
                    export_pdf_flag=export_pdf_flag, deduplicate=deduplicate)
    save_report_record(engagement_id, meta, output_path)

    print(green(f"\n  ✔ HTML: {output_path}"))

    if export_pdf_flag:
        pdf_path = output_path.replace(".html", ".pdf")
        if os.path.exists(pdf_path):
            print(green(f"  ✔ PDF:  {pdf_path}"))
        else:
            print(yellow("  ⚠ PDF failed — install weasyprint or wkhtmltopdf"))

    print(dim(f"\n  View: file://{output_path}"))

    if args.open:
        subprocess.Popen(["xdg-open", output_path],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def cmd_report_list(args):
    reports = list_reports(args.engagement)
    print_header("Reports")
    if not reports:
        print(dim("  No reports generated yet."))
        return
    rows = [(r["id"], r["engagement_id"], r["template"], r["generated_at"][:16], r["output_path"][-50:])
            for r in reports]
    print_table(["ID", "Eng#", "Template", "Generated", "Path"], rows, [5, 6, 14, 18, 52])


# ── RETEST command ─────────────────────────────────────────────────────────────

def cmd_retest(args):
    client_id = args.client
    client = get_client(client_id)
    if not client:
        print(red(f"  ✗ Client #{client_id} not found"))
        sys.exit(1)

    findings = get_open_findings_for_retest(client_id)
    print_header(f"Retest Tracker — {client['name']}")

    if not findings:
        print(green("  ✔ No open findings from previous engagements."))
        return

    print(f"  {len(findings)} open finding(s) from previous engagements:\n")
    for f in findings:
        print(f"  {sev_colored(f['severity'])} [{f['tool']}] {f['title'][:60]}")
        print(dim(f"    Engagement: {f['engagement_title']} ({f['start_date']})"))

        status = prompt("  Retest status (Fixed/Not Fixed/Partial/Skip)", "Skip")
        if status.lower() != "skip":
            notes = prompt("  Retest notes")
            update_finding(f["id"], {
                "retest_status": status,
                "retest_date": datetime.now().strftime("%Y-%m-%d"),
                "retest_notes": notes,
                "status": "Closed" if status == "Fixed" else f["status"],
            })
            print(green(f"  ✔ Updated"))
        print()


# ── STATS command ──────────────────────────────────────────────────────────────

def cmd_stats(args):
    """Show a risk dashboard for an engagement or client."""
    if args.engagement:
        eng = get_engagement(args.engagement)
        if not eng:
            print(red(f"  ✗ Engagement #{args.engagement} not found"))
            return
        stats = get_engagement_stats(args.engagement)
        findings = get_findings(args.engagement)

        print_header(f"Risk Dashboard — {eng['title']}")
        print(f"  Client:    {bold(eng['client_name'])}")
        print(f"  Type:      {eng['pentest_type']}")
        print(f"  Period:    {eng['start_date']} → {eng['end_date']}")
        print(f"  Status:    {eng['status']}")
        print()

        # Severity bar
        total = stats["total_findings"] or 1
        bar_width = 50
        print(f"  {bold('Severity Breakdown')}  ({stats['total_findings']} total)")
        for sev, fn_color in [("Critical", red), ("High", red),
                               ("Medium", yellow), ("Low", green)]:
            cnt  = stats["by_severity"].get(sev, 0)
            fill = int(cnt / total * bar_width)
            bar  = "█" * fill + "░" * (bar_width - fill)
            print(f"  {fn_color(sev):18s} {bar} {cnt}")
        print()

        # By tool
        print(f"  {bold('Tools')}: {', '.join(stats['tools_used']) or 'none'}")
        print()

        # Top findings
        critical_high = [f for f in findings if f["severity"] in ("Critical", "High")]
        if critical_high:
            print(f"  {bold('Critical / High Findings:')}")
            for f in critical_high[:10]:
                host = f.get("affected_host") or f.get("affected_url") or ""
                print(f"  {sev_colored(f['severity'])} {f['title'][:55]}")
                if host:
                    print(dim(f"    → {host}"))
    else:
        # Cross-engagement summary for a client
        engagements = list_engagements(args.client)
        if not engagements:
            print(yellow("  No engagements found."))
            return
        client = get_client(args.client or engagements[0]["client_id"])
        print_header(f"Client Risk History — {client['name']}")

        rows = []
        for e in engagements:
            s = get_engagement_stats(e["id"])
            rows.append((
                e["id"], e["title"][:35], e["start_date"],
                str(s["by_severity"].get("Critical", 0)),
                str(s["by_severity"].get("High", 0)),
                str(s["by_severity"].get("Medium", 0)),
                str(s["total_findings"]),
            ))
        print_table(
            ["ID", "Engagement", "Start", "Crit", "High", "Med", "Total"],
            rows, [5, 37, 12, 6, 6, 6, 7]
        )


# ── CONFIG command ─────────────────────────────────────────────────────────────

def cmd_config(args):
    if args.config_cmd == "show":
        print_header("Configuration")
        print(cfg_show())

    elif args.config_cmd == "set":
        cfg_set(args.key, args.value)
        print(green(f"  ✔ {args.key} = {args.value!r}"))

    elif args.config_cmd == "setup":
        print_header("First-Time Setup")
        print(dim("  Set your defaults — press Enter to skip any field\n"))
        cfg = load_cfg()

        company = input(f"  Company name [{cfg.get('company','') or 'press Enter to skip'}]: ").strip()
        if company:
            cfg["company"] = company

        lead = input(f"  Your name (lead pentester) [{cfg.get('lead_pentester','') or 'press Enter to skip'}]: ").strip()
        if lead:
            cfg["lead_pentester"] = lead

        tmpl = input(f"  Default template [professional/executive/remediation]: ").strip()
        if tmpl in ("professional", "executive", "remediation"):
            cfg["default_template"] = tmpl

        auto_open = input("  Auto-open reports in browser? [y/N]: ").strip().lower()
        cfg["auto_open_report"] = auto_open == "y"

        save_cfg(cfg)
        print(green("\n  ✔ Config saved to ~/.penreport/config.json"))


# ── EXPORT command ─────────────────────────────────────────────────────────────

def cmd_export(args):
    engagement_id = args.engagement
    engagement    = get_engagement(engagement_id)
    if not engagement:
        print(red(f"  ✗ Engagement #{engagement_id} not found"))
        return

    findings = get_findings(engagement_id)
    if not findings:
        print(yellow("  No findings to export."))
        return

    fmt = args.format.lower()
    output_path = args.output

    if not output_path:
        ext_map = {"csv": ".csv", "json": ".json", "markdown": ".md", "md": ".md"}
        ext = ext_map.get(fmt, ".txt")
        os.makedirs(EXPORTS_DIR, exist_ok=True)
        ts   = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_path = os.path.join(EXPORTS_DIR,
                                   f"findings_{engagement_id}_{ts}{ext}")

    try:
        export_findings(findings, dict(engagement), fmt=fmt, output_path=output_path)
        print(green(f"  ✔ Exported {len(findings)} findings ({fmt.upper()})"))
        print(dim(f"  Path: {output_path}"))
    except Exception as e:
        print(red(f"  ✗ Export failed: {e}"))


# ── FINDING ADD command ────────────────────────────────────────────────────────

def cmd_finding_add(args):
    """Manually add a finding that wasn't caught by automated tools."""
    engagement_id = args.engagement
    if not get_engagement(engagement_id):
        print(red(f"  ✗ Engagement #{engagement_id} not found"))
        return

    print_header("Add Manual Finding")
    print(dim("  Use this for findings discovered through manual testing.\n"))

    title = prompt("Title")
    if not title:
        print(red("  ✗ Title is required"))
        return

    print("  Severity options: Critical / High / Medium / Low / Info")
    severity = prompt("Severity", "High")
    if severity not in ("Critical", "High", "Medium", "Low", "Info"):
        severity = "High"

    host    = prompt("Affected host/URL (optional)")
    desc    = []
    print("  Description (end with a lone '.' on its own line):")
    while True:
        line = input("  > ")
        if line.strip() == ".":
            break
        desc.append(line)
    description = "\n".join(desc)

    rec = []
    print("  Recommendation (end with '.'):")
    while True:
        line = input("  > ")
        if line.strip() == ".":
            break
        rec.append(line)
    recommendation = "\n".join(rec)

    tags = prompt("Tags (comma-separated, optional)")

    finding = {
        "tool":            "manual",
        "title":           title,
        "severity":        severity,
        "description":     description,
        "recommendation":  recommendation,
        "affected_host":   host,
        "tags":            tags,
    }

    fid = add_finding(engagement_id, finding)
    print(green(f"\n  ✔ Finding #{fid} added to engagement #{engagement_id}"))
    print(dim(f"  Edit anytime: penreport findings edit --id {fid}"))


# ── BULK CLOSE command ─────────────────────────────────────────────────────────

def cmd_bulk_close(args):
    """Mark all findings of a given severity as Closed/Accepted in bulk."""
    engagement_id = args.engagement
    engagement    = get_engagement(engagement_id)
    if not engagement:
        print(red(f"  ✗ Engagement #{engagement_id} not found"))
        return

    severity_filter = args.severity  # None = all
    findings = get_findings(engagement_id)
    if severity_filter:
        targets = [f for f in findings
                   if f["severity"] == severity_filter and f.get("status") != "Closed"]
    else:
        targets = [f for f in findings if f.get("status") != "Closed"]

    if not targets:
        print(yellow(f"  No open findings{' with severity ' + severity_filter if severity_filter else ''}."))
        return

    print_header(f"Bulk Close — Engagement #{engagement_id}")
    print(f"  {len(targets)} finding(s) will be marked as {bold(args.new_status)}:")
    for f in targets[:15]:
        print(f"  {sev_colored(f['severity'])} {f['title'][:60]}")
    if len(targets) > 15:
        print(dim(f"  ... and {len(targets)-15} more"))

    confirm = input(f"\n  Mark all as '{args.new_status}'? [y/N]: ").strip().lower()
    if confirm != "y":
        print(dim("  Cancelled."))
        return

    for f in targets:
        update_finding(f["id"], {"status": args.new_status})

    print(green(f"\n  ✔ {len(targets)} findings marked as {args.new_status}"))


# ── SCAN command ──────────────────────────────────────────────────────────────

def cmd_scan(args):
    """Run a pentest tool and import results in one step."""
    engagement_id = args.engagement
    if not get_engagement(engagement_id):
        print(red(f"  ✗ Engagement #{engagement_id} not found"))
        return

    try:
        from shared.scanner import scan_and_import
    except ImportError as e:
        print(red(f"  ✗ Scanner module error: {e}"))
        return

    try:
        count, tool_name = scan_and_import(
            tool=args.scan_tool,
            target=args.target,
            engagement_id=engagement_id,
            token=getattr(args, "token", None),
            mode=getattr(args, "mode", "pb"),
            flags=getattr(args, "flags", "") or "",
        )
    except ValueError as e:
        print(red(f"  ✗ {e}"))
        return

    if count:
        print(green(f"\n  ✔ {count} findings imported from {tool_name}"))
        print(dim(f"  Review: penreport findings list --engagement {engagement_id}"))
    else:
        print(yellow(f"\n  ⚠ No findings extracted from {tool_name} output"))


# ── ENGAGEMENT EDIT command ────────────────────────────────────────────────────

def cmd_engagement_edit(args):
    eng = get_engagement(args.id)
    if not eng:
        print(red(f"  ✗ Engagement #{args.id} not found"))
        return

    print_header(f"Edit Engagement #{args.id}")
    print(dim("  Press Enter to keep current value.\n"))

    fields = {}

    new_title = input(f"  Title [{eng['title']}]: ").strip()
    if new_title: fields["title"] = new_title

    new_scope = input(f"  Scope [{(eng.get('scope') or '')[:50]}]: ").strip()
    if new_scope: fields["scope"] = new_scope

    new_start = input(f"  Start date [{eng.get('start_date','')}]: ").strip()
    if new_start: fields["start_date"] = new_start

    new_end = input(f"  End date [{eng.get('end_date','')}]: ").strip()
    if new_end: fields["end_date"] = new_end

    print(f"  Status options: In Progress / Completed / Pending Review / Cancelled")
    new_status = input(f"  Status [{eng.get('status','')}]: ").strip()
    if new_status: fields["status"] = new_status

    new_notes = input(f"  Notes (one line): ").strip()
    if new_notes: fields["notes"] = new_notes

    if fields:
        from db.database import get_connection
        conn = get_connection()
        sets = ", ".join(f"{k}=?" for k in fields)
        vals = list(fields.values()) + [args.id]
        conn.execute(f"UPDATE engagements SET {sets}, updated_at=datetime('now') WHERE id=?", vals)
        conn.commit(); conn.close()
        print(green(f"\n  ✔ Engagement #{args.id} updated"))
    else:
        print(dim("  No changes made."))


# ── MIGRATE command ────────────────────────────────────────────────────────────

def cmd_migrate(args):
    print_header("Database Migration")
    count = migrate(verbose=True)
    if count == 0:
        print(green("  ✔ Database is up to date"))
    else:
        print(green(f"\n  ✔ Applied {count} migration(s)"))


# ── SESSION PT command ────────────────────────────────────────────────────────

def cmd_session_pt(args):
    """Run automated session management pentest against a target."""
    print_header("Session Management Penetration Test")

    target   = args.target
    eid      = args.engagement
    timeout  = args.timeout

    if not get_engagement(eid):
        print(red(f"  ✗ Engagement #{eid} not found"))
        return

    # Optional credentials
    credentials = None
    login_path  = "/login"
    if args.username and args.password:
        credentials = {
            args.username_field: args.username,
            args.password_field: args.password,
        }
        login_path = args.login_path
        print(dim(f"  Auth: {args.username} @ {login_path}"))

    print(f"  Target:     {bold(target)}")
    print(f"  Engagement: #{eid}")
    print(f"  Timeout:    {timeout}s")
    print(f"  Mode:       {'authenticated' if credentials else 'unauthenticated'}")
    print()

    try:
        from shared.session_pt.engine import SessionPTEngine
    except ImportError as e:
        print(red(f"  ✗ Session PT engine not found: {e}"))
        return

    last_step = [""]

    def on_progress(step, pct):
        bar_w = 40
        filled = int(pct / 100 * bar_w)
        bar = "█" * filled + "░" * (bar_w - filled)
        print(f"\r  [{bar}] {pct:3d}%  {step[:45]:<45}", end="", flush=True)
        last_step[0] = step

    engine = SessionPTEngine(target, timeout=timeout, progress_callback=on_progress)
    if credentials:
        engine.credentials         = credentials
        engine._login_path_override = login_path

    result = engine.run()
    print()  # newline after progress bar
    print()

    # Print summary
    summary = result.summary()
    sev_order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
    by_sev = summary.get("by_severity", {})

    print(f"  {bold('Results:')}  {summary['total']} finding(s)  |  ", end="")
    for sev, fn_col in [("Critical", red), ("High", red),
                          ("Medium", yellow), ("Low", green)]:
        cnt = by_sev.get(sev, 0)
        if cnt:
            print(f"{fn_col(sev)} {cnt}  ", end="")
    print()

    if result.errors:
        print(yellow(f"\n  ⚠ Warnings during scan:"))
        for e in result.errors:
            print(dim(f"    {e}"))

    print()

    # Print findings sorted by severity
    sorted_findings = sorted(
        result.findings,
        key=lambda f: sev_order.get(f.severity, 5)
    )
    for f in sorted_findings:
        print(f"  {sev_colored(f.severity)} [{f.check_id}] {f.title}")
        if f.affected and f.affected != target:
            print(dim(f"    Affected: {f.affected}"))

    # Import into DB
    print()
    added = 0
    for f in result.raw_findings:
        add_finding(eid, f)
        added += 1
    store_raw_scan(eid, "session_pt",
                   f'{{"target": "{target}", "scan_date": "{result.scan_date}"}}',
                   {"tool": "session_pt",
                    "raw_findings": result.raw_findings,
                    "summary": summary})

    print(green(f"  ✔ {added} finding(s) imported into engagement #{eid}"))
    print(dim(f"  Review: penreport findings list --engagement {eid}"))
    print(dim(f"  Report: penreport report generate --engagement {eid} --template remediation"))


# ── LAUNCH command ────────────────────────────────────────────────────────────

def cmd_launch(args):
    """
    Interactive launcher — shows each tool with its pre-built command,
    lets the user tick which to run, then executes them sequentially
    with live output streaming.
    """
    from shared.launcher import (
        TOOL_REGISTRY, check_tool_installed, build_command,
        run_tool_job, _new_job
    )
    import uuid

    eid = args.engagement
    if not get_engagement(eid):
        print(red(f"  ✗ Engagement #{eid} not found"))
        return

    print_header("Scan Launcher")
    print(dim("  Check which tools are installed, configure targets, then run.\n"))

    # Get install status for all tools
    tool_names = list(TOOL_REGISTRY.keys())
    statuses   = {t: check_tool_installed(t) for t in tool_names}

    # Show tool table
    print(f"  {'Tool':12s}  {'Installed':10s}  {'Default Command'}")
    print("  " + "─" * 70)
    for name, reg in TOOL_REGISTRY.items():
        st      = statuses[name]
        inst_s  = green("✔ yes") if st["installed"] else red("✗ no ")
        ver     = f"  v{st['version']}" if st.get("version") else ""
        tmpl    = reg["command_template"].replace("{target}", "<target>") \
                                         .replace("{output_file}", "<auto>") \
                                         .replace("{script_file}", "<auto>") \
                                         .replace("{token}", "<token>")
        print(f"  {bold(name):20s}  {inst_s}{ver:<14}  {dim(tmpl[:55])}")
    print()

    # Per-tool configuration
    selected = []
    for name, reg in TOOL_REGISTRY.items():
        st = statuses[name]

        if not st["installed"]:
            skip = prompt(
                f"  {red('✗')} {bold(name)} is not installed. Skip it? [Y/n]", "Y"
            ).strip().upper()
            if skip != "N":
                print(dim(f"    Install: {reg['install'].get('linux','')}"))
                continue

        enable = prompt(
            f"  Run {bold(name)}? [Y/n]", "Y"
        ).strip().upper()
        if enable == "N":
            continue

        # Target
        default_target = args.target or ""
        target = prompt(
            f"    Target for {name}",
            default_target if default_target else None
        ).strip()
        if not target:
            print(yellow("    ⚠ No target — skipping"))
            continue

        # Flags
        default_flags = reg["default_flags"]
        flags = prompt(f"    Flags (Enter for default: {default_flags})", default_flags)

        # JWT token
        token = ""
        if reg["requires_token"]:
            token = prompt("    JWT token").strip()
            if not token:
                print(yellow("    ⚠ jwt_tool requires a token — skipping"))
                continue

        selected.append({
            "tool": name, "target": target,
            "custom_flags": flags, "token": token,
        })

    if not selected:
        print(yellow("\n  No tools selected."))
        return

    print()
    print(bold(f"  Ready to run {len(selected)} tool(s):"))
    for s in selected:
        try:
            built = build_command(s["tool"], s["target"], s["custom_flags"], s["token"])
            print(f"  {dim('▶')} {built['display']}")
        except Exception as e:
            print(f"  {red('✗')} {s['tool']}: {e}")
    print()

    confirm = prompt("  Launch now? [Y/n]", "Y").strip().upper()
    if confirm == "N":
        print(dim("  Cancelled."))
        return

    # Run tools sequentially (safer, easier to read output)
    total_findings = 0
    for s in selected:
        name   = s["tool"]
        target = s["target"]
        try:
            built = build_command(name, target, s["custom_flags"], s["token"])
        except Exception as e:
            print(red(f"\n  ✗ {name}: {e}"))
            continue

        print()
        print(bold(f"  ━━ {TOOL_REGISTRY[name]['icon']} {name} ━━"))
        print(dim(f"  {built['display']}"))
        print()

        job_id = f"cli_{uuid.uuid4().hex[:6]}_{name}"
        _new_job(job_id, name, target, eid, built["display"])

        # Run synchronously in CLI — stream output directly
        import subprocess, shutil
        binary = built["cmd"][0]
        if not shutil.which(binary):
            print(red(f"  ✗ '{binary}' not in PATH"))
            reg = TOOL_REGISTRY.get(name, {})
            print(dim(f"  Install: {reg.get('install',{}).get('linux','')}"))
            continue

        output_lines = []
        try:
            proc = subprocess.Popen(
                built["cmd"],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True, bufsize=1,
            )
            for line in proc.stdout:
                print("  " + line, end="")
                output_lines.append(line)
            proc.wait()
        except KeyboardInterrupt:
            print(yellow("\n  ⚠ Interrupted — importing what was captured so far"))
            proc.terminate()
        except Exception as e:
            print(red(f"\n  ✗ Error: {e}"))
            continue

        raw = "".join(output_lines)

        # Read output file if applicable
        if built["output_file"] and os.path.exists(built["output_file"]):
            try:
                with open(built["output_file"]) as f:
                    raw = f.read()
                os.unlink(built["output_file"])
            except Exception:
                pass

        # Clean up w3af script
        if built["script_file"] and os.path.exists(built["script_file"]):
            try: os.unlink(built["script_file"])
            except Exception: pass

        # Import findings
        if raw.strip():
            from parsers import parse_output
            result   = parse_output(raw, name)
            findings = result.get("raw_findings", [])
            store_raw_scan(eid, name, raw, result)
            count = 0
            for f in findings:
                add_finding(eid, f)
                count += 1
            total_findings += count
            print()
            print(green(f"  ✔ {count} findings imported from {name}"))
        else:
            print(yellow(f"\n  ⚠ No output to parse from {name}"))

    print()
    print(bold(f"  ━━ Launch Complete ━━"))
    print(green(f"  ✔ {total_findings} total findings imported into engagement #{eid}"))
    print(dim(f"  Review:  penreport findings list --engagement {eid}"))
    print(dim(f"  Report:  penreport report generate --engagement {eid} --template remediation --pdf"))


# ── BANNER ─────────────────────────────────────────────────────────────────────

BANNER = f"""
{bold('  ██████╗ ███████╗███╗  ██╗██████╗ ███████╗██████╗  ██████╗ ██████╗ ████████╗')}
{bold('  ██╔══██╗██╔════╝████╗ ██║██╔══██╗██╔════╝██╔══██╗██╔═══██╗██╔══██╗╚══██╔══╝')}
{bold('  ██████╔╝█████╗  ██╔██╗██║██████╔╝█████╗  ██████╔╝██║   ██║██████╔╝   ██║   ')}
{bold('  ██╔═══╝ ██╔══╝  ██║╚████║██╔══██╗██╔══╝  ██╔═══╝ ██║   ██║██╔══██╗   ██║   ')}
{bold('  ██║     ███████╗██║ ╚███║██║  ██║███████╗██║     ╚██████╔╝██║  ██║   ██║   ')}
{bold('  ╚═╝     ╚══════╝╚═╝  ╚══╝╚═╝  ╚═╝╚══════╝╚═╝      ╚═════╝ ╚═╝  ╚═╝   ╚═╝   ')}
{dim('  Automated Penetration Testing Report Generator')}
{dim('  Supports: nmap | nikto | wapiti | w3af | jwt_tool')}
"""


# ── MAIN ───────────────────────────────────────────────────────────────────────

def main():
    print(BANNER)
    init_db()
    migrate()  # apply any pending schema upgrades silently

    # Load config defaults
    cfg = load_cfg()

    parser = argparse.ArgumentParser(prog="penreport", description="Pentest Report Generator")
    sub = parser.add_subparsers(dest="command")

    # ── import ──────────────────────────────────────────────────────────────
    p_import = sub.add_parser("import", help="Import tool output (pipe or file)")
    p_import.add_argument("--tool", default="auto",
                          choices=["auto", "nmap", "nikto", "wapiti", "w3af", "jwt_tool"])
    p_import.add_argument("--file", help="Input file path (alternative to pipe)")
    p_import.add_argument("--engagement", type=int, required=True)

    # ── launch ───────────────────────────────────────────────────────────────
    p_launch = sub.add_parser("launch",
                              help="Interactive launcher — run any/all 5 tools and auto-import")
    p_launch.add_argument("--engagement", type=int, required=True,
                          help="Engagement ID to save findings to")
    p_launch.add_argument("--target", default="",
                          help="Default target (pre-fills all tools; can override per tool)")

    # ── scan ────────────────────────────────────────────────────────────────
    p_scan = sub.add_parser("scan", help="Run a tool and import results in one step")
    p_scan.add_argument("scan_tool", choices=["nmap", "nikto", "wapiti", "jwt"],
                        help="Tool to run")
    p_scan.add_argument("--target",     required=True, help="Target IP / URL")
    p_scan.add_argument("--engagement", type=int, required=True)
    p_scan.add_argument("--token",      help="JWT token (jwt_tool only)")
    p_scan.add_argument("--mode",       default="pb",
                        help="jwt_tool mode (default: pb = playbook)")
    p_scan.add_argument("--flags",      default="",
                        help="Extra flags passed to the tool")

    # ── client ──────────────────────────────────────────────────────────────
    p_client = sub.add_parser("client", help="Client management")
    client_sub = p_client.add_subparsers(dest="client_cmd")
    client_sub.add_parser("new")
    client_sub.add_parser("list")

    # ── engagement ──────────────────────────────────────────────────────────
    p_eng = sub.add_parser("engagement", help="Engagement management")
    eng_sub = p_eng.add_subparsers(dest="eng_cmd")
    p_eng_new = eng_sub.add_parser("new")
    p_eng_new.add_argument("--client", type=int)
    p_eng_list = eng_sub.add_parser("list")
    p_eng_list.add_argument("--client", type=int)
    p_eng_edit = eng_sub.add_parser("edit")
    p_eng_edit.add_argument("--id", type=int, required=True)

    # ── findings ────────────────────────────────────────────────────────────
    p_find = sub.add_parser("findings", help="View and manage findings")
    find_sub = p_find.add_subparsers(dest="find_cmd")

    p_fl = find_sub.add_parser("list")
    p_fl.add_argument("--engagement", type=int, required=True)
    p_fl.add_argument("--severity",
                      choices=["Critical", "High", "Medium", "Low", "Info"])
    p_fl.add_argument("--tool")
    p_fl.add_argument("--status",
                      choices=["Open", "Closed", "Accepted", "In Progress"])

    p_fe = find_sub.add_parser("edit")
    p_fe.add_argument("--id", type=int, required=True)

    p_fd = find_sub.add_parser("delete")
    p_fd.add_argument("--id", type=int, required=True)

    p_fa = find_sub.add_parser("add", help="Manually add a finding")
    p_fa.add_argument("--engagement", type=int, required=True)

    p_fb = find_sub.add_parser("bulk-close",
                               help="Mark multiple findings as Closed/Accepted")
    p_fb.add_argument("--engagement",  type=int, required=True)
    p_fb.add_argument("--severity",
                      choices=["Critical", "High", "Medium", "Low", "Info"],
                      help="Filter by severity (omit = all)")
    p_fb.add_argument("--new-status", default="Closed",
                      choices=["Closed", "Accepted"])

    # ── report ──────────────────────────────────────────────────────────────
    p_rep = sub.add_parser("report", help="Generate or list reports")
    rep_sub = p_rep.add_subparsers(dest="rep_cmd")
    p_rg = rep_sub.add_parser("generate")
    p_rg.add_argument("--engagement", type=int, required=True)
    p_rg.add_argument("--template",
                      choices=["professional", "executive", "remediation"],
                      default=cfg.get("default_template", "professional"))
    p_rg.add_argument("--open",     action="store_true",
                      help="Auto-open in browser")
    p_rg.add_argument("--pdf",      action="store_true",
                      help="Also export PDF")
    p_rg.add_argument("--no-dedup", action="store_true",
                      help="Skip deduplication")
    p_rl = rep_sub.add_parser("list")
    p_rl.add_argument("--engagement", type=int)

    # ── export ──────────────────────────────────────────────────────────────
    p_exp = sub.add_parser("export", help="Export findings to CSV / JSON / Markdown")
    p_exp.add_argument("--engagement", type=int, required=True)
    p_exp.add_argument("--format", choices=["csv", "json", "markdown", "md"],
                       default="csv")
    p_exp.add_argument("--output", help="Output file path (auto-generated if omitted)")

    # ── stats ────────────────────────────────────────────────────────────────
    p_stats = sub.add_parser("stats", help="Risk dashboard for an engagement or client")
    p_stats.add_argument("--engagement", type=int)
    p_stats.add_argument("--client",     type=int)

    # ── retest ───────────────────────────────────────────────────────────────
    p_retest = sub.add_parser("retest", help="Track retest status")
    p_retest.add_argument("--client", type=int, required=True)

    # ── config ───────────────────────────────────────────────────────────────
    p_cfg = sub.add_parser("config", help="View or set configuration defaults")
    cfg_sub = p_cfg.add_subparsers(dest="config_cmd")
    cfg_sub.add_parser("show")
    cfg_sub.add_parser("setup")
    p_cfg_set = cfg_sub.add_parser("set")
    p_cfg_set.add_argument("key")
    p_cfg_set.add_argument("value")

    # ── sessionpt ─────────────────────────────────────────────────────────────
    p_spt = sub.add_parser("sessionpt",
                           help="Run automated session management pentest")
    p_spt.add_argument("--target",         required=True,
                       help="Target URL or IP (e.g. https://app.target.com or 10.0.0.5)")
    p_spt.add_argument("--engagement",     type=int, required=True)
    p_spt.add_argument("--timeout",        type=int, default=15,
                       help="HTTP request timeout in seconds (default: 15)")
    p_spt.add_argument("--username",       default="",
                       help="Username for authenticated scan (optional)")
    p_spt.add_argument("--password",       default="",
                       help="Password for authenticated scan (optional)")
    p_spt.add_argument("--login-path",     default="/login",
                       help="Login form path (default: /login)")
    p_spt.add_argument("--username-field", default="username",
                       help="HTML name of the username input field (default: username)")
    p_spt.add_argument("--password-field", default="password",
                       help="HTML name of the password input field (default: password)")

    # ── migrate ──────────────────────────────────────────────────────────────
    sub.add_parser("migrate", help="Apply pending database migrations")

    # ── Dispatch ─────────────────────────────────────────────────────────────
    args = parser.parse_args()

    dispatch = {
        ("import",      None):           cmd_import,
        ("launch",      None):           cmd_launch,
        ("scan",        None):           cmd_scan,
        ("client",      "new"):          cmd_client_new,
        ("client",      "list"):         cmd_client_list,
        ("engagement",  "new"):          cmd_engagement_new,
        ("engagement",  "list"):         cmd_engagement_list,
        ("engagement",  "edit"):         cmd_engagement_edit,
        ("findings",    "list"):         cmd_findings_list,
        ("findings",    "edit"):         cmd_findings_edit,
        ("findings",    "delete"):       cmd_findings_delete,
        ("findings",    "add"):          cmd_finding_add,
        ("findings",    "bulk-close"):   cmd_bulk_close,
        ("report",      "generate"):     cmd_report_generate,
        ("report",      "list"):         cmd_report_list,
        ("export",      None):           cmd_export,
        ("stats",       None):           cmd_stats,
        ("retest",      None):           cmd_retest,
        ("config",      "show"):         cmd_config,
        ("config",      "setup"):        cmd_config,
        ("config",      "set"):          cmd_config,
        ("migrate",     None):           cmd_migrate,
        ("sessionpt",   None):           cmd_session_pt,
    }

    cmd = args.command
    sub_cmd = getattr(args, "find_cmd",
               getattr(args, "rep_cmd",
               getattr(args, "client_cmd",
               getattr(args, "eng_cmd",
               getattr(args, "config_cmd", None)))))

    handler = dispatch.get((cmd, sub_cmd)) or dispatch.get((cmd, None))
    if handler:
        handler(args)
    else:
        cfg_val = load_cfg()
        print(f"  {bold('Quick Start:')}")
        print(dim("  penreport config setup                            # save your name & company once"))
        print(dim("  penreport client new"))
        print(dim("  penreport engagement new --client 1"))
        print()
        print(f"  {bold('Import scan output:')}")
        print(dim("  nmap -sV target            | penreport import --engagement 1"))
        print(dim("  nikto -h http://target     | penreport import --engagement 1"))
        print(dim("  penreport scan nmap        --target 10.0.0.0/24 --engagement 1"))
        print()
        print(f"  {bold('Launch all tools interactively:')}")
        print(dim("  penreport launch           --engagement 1"))
        print(dim("  penreport launch           --engagement 1 --target https://target.com"))
        print()
        print(f"  {bold('Review & report:')}")
        print(dim("  penreport stats            --engagement 1"))
        print(dim("  penreport findings list    --engagement 1 --severity High"))
        print(dim("  penreport findings add     --engagement 1"))
        print(dim("  penreport export           --engagement 1 --format csv"))
        print(dim("  penreport report generate  --engagement 1 --template remediation --pdf"))
        print()
        print(f"  {bold('Session management PT:')}")
        print(dim("  penreport sessionpt        --target https://app.target.com --engagement 1"))
        print(dim("  penreport sessionpt        --target https://app.target.com --engagement 1 \\"))
        print(dim("                             --username admin --password test123 --login-path /login"))
        print()
        parser.print_help()


if __name__ == "__main__":
    main()
