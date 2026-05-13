"""
shared/exporter.py — Export findings to CSV, JSON, or Markdown summary.
Used by both CLI (penreport export) and web API (/api/export).
"""

import csv
import json
import io
import os
from datetime import datetime
from typing import List, Optional


# ── CSV export ────────────────────────────────────────────────────────────────

CSV_FIELDS = [
    "id", "severity", "title", "tool", "affected_host", "affected_url",
    "description", "recommendation", "status", "retest_status",
    "cvss_score", "cvss_vector", "tags", "created_at",
]


def to_csv(findings: List[dict], output_path: Optional[str] = None) -> str:
    """Export findings to CSV. Returns the CSV string and optionally writes to file."""
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=CSV_FIELDS, extrasaction="ignore",
                            lineterminator="\n")
    writer.writeheader()
    for f in findings:
        row = {k: f.get(k, "") for k in CSV_FIELDS}
        # Flatten raw_data JSON if present
        if not row["cvss_score"] and f.get("raw_data"):
            try:
                rd = json.loads(f["raw_data"])
                row["cvss_score"] = rd.get("cvss_score", "")
            except Exception:
                pass
        writer.writerow(row)

    result = buf.getvalue()
    if output_path:
        os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
        with open(output_path, "w", newline="", encoding="utf-8") as f:
            f.write(result)
    return result


# ── JSON export ───────────────────────────────────────────────────────────────

def to_json(findings: List[dict], engagement: dict,
            output_path: Optional[str] = None, indent: int = 2) -> str:
    """Export full findings with engagement metadata to JSON."""
    payload = {
        "exported_at": datetime.now().isoformat(),
        "engagement": {
            "id":            engagement.get("id"),
            "title":         engagement.get("title"),
            "client":        engagement.get("client_name"),
            "pentest_type":  engagement.get("pentest_type"),
            "start_date":    engagement.get("start_date"),
            "end_date":      engagement.get("end_date"),
        },
        "summary": {
            "total":    len(findings),
            "critical": sum(1 for f in findings if f.get("severity") == "Critical"),
            "high":     sum(1 for f in findings if f.get("severity") == "High"),
            "medium":   sum(1 for f in findings if f.get("severity") == "Medium"),
            "low":      sum(1 for f in findings if f.get("severity") in ("Low", "Info")),
        },
        "findings": [],
    }

    for f in findings:
        entry = {k: f.get(k) for k in CSV_FIELDS}
        # Parse nested raw_data
        if f.get("raw_data"):
            try:
                entry["raw_data"] = json.loads(f["raw_data"])
            except Exception:
                entry["raw_data"] = f.get("raw_data")
        payload["findings"].append(entry)

    result = json.dumps(payload, indent=indent, default=str)
    if output_path:
        os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as fh:
            fh.write(result)
    return result


# ── Markdown summary export ───────────────────────────────────────────────────

def to_markdown(findings: List[dict], engagement: dict,
                output_path: Optional[str] = None) -> str:
    """Export findings as a Markdown document — good for GitHub issues / wikis."""
    sev_order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    sorted_f  = sorted(findings, key=lambda f: sev_order.get(f.get("severity", "Low"), 4))

    counts = {s: sum(1 for f in sorted_f if f.get("severity") == s)
              for s in ["Critical", "High", "Medium", "Low"]}

    lines = [
        f"# {engagement.get('title', 'Pentest Report')}",
        f"> **Client:** {engagement.get('client_name', '—')}  ",
        f"> **Period:** {engagement.get('start_date', '')} → {engagement.get('end_date', '')}  ",
        f"> **Exported:** {datetime.now().strftime('%Y-%m-%d %H:%M')}",
        "",
        "## Risk Summary",
        "",
        "| Severity | Count |",
        "|----------|-------|",
    ]
    for sev in ["Critical", "High", "Medium", "Low"]:
        lines.append(f"| {sev} | {counts.get(sev, 0)} |")

    lines += ["", "---", "", "## Findings", ""]

    for i, f in enumerate(sorted_f, 1):
        sev   = f.get("severity", "Info")
        title = f.get("title", "Untitled")
        host  = f.get("affected_host") or f.get("affected_url") or "—"
        tool  = f.get("tool", "").upper()
        desc  = (f.get("description") or "").strip()
        rec   = (f.get("recommendation") or "").strip()
        cvss  = f.get("cvss_score")
        tags  = f.get("tags") or ""

        lines += [
            f"### FIND-{i:03d} — {title}",
            "",
            f"**Severity:** {sev}  |  **Tool:** `{tool}`  |  **Target:** `{host}`",
            "",
        ]
        if cvss:
            lines += [f"**CVSS:** {cvss}  |  `{f.get('cvss_vector', '')}`", ""]
        if tags:
            lines += [f"**Tags:** {tags}", ""]

        if desc:
            lines += ["**Description:**", "", desc, ""]
        if rec:
            lines += ["**Recommendation:**", "", rec, ""]

        lines += [f"**Status:** {f.get('status', 'Open')}  ", "---", ""]

    result = "\n".join(lines)
    if output_path:
        os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as fh:
            fh.write(result)
    return result


# ── Dispatcher ────────────────────────────────────────────────────────────────

FORMATS = {
    "csv":      (to_csv,      ".csv"),
    "json":     (to_json,     ".json"),
    "markdown": (to_markdown, ".md"),
    "md":       (to_markdown, ".md"),
}


def export_findings(findings: List[dict], engagement: dict,
                    fmt: str = "csv",
                    output_path: Optional[str] = None) -> str:
    """
    Export findings in the given format.
    fmt: 'csv' | 'json' | 'markdown' | 'md'
    Returns the exported string.
    """
    fmt = fmt.lower()
    if fmt not in FORMATS:
        raise ValueError(f"Unknown format '{fmt}'. Choose: {', '.join(FORMATS)}")

    fn, ext = FORMATS[fmt]

    # Auto-generate output path if not given
    if output_path is None:
        eid  = engagement.get("id", "0")
        ts   = datetime.now().strftime("%Y%m%d_%H%M%S")
        name = f"findings_{eid}_{ts}{ext}"
        output_path = os.path.join(os.path.expanduser("~/.penreport/exports"), name)
        os.makedirs(os.path.dirname(output_path), exist_ok=True)

    if fmt in ("json", "markdown", "md"):
        return fn(findings, engagement, output_path)
    else:
        return fn(findings, output_path)
