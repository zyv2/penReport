"""
db/database.py — SQLite-backed storage for pentest reports, findings, and clients.
Supports multi-engagement tracking and retest workflow.
"""

import sqlite3
import json
import os
from datetime import datetime
from typing import Optional, List, Dict, Any
from dataclasses import dataclass

DB_PATH = os.path.expanduser("~/.penreport/penreport.db")


def get_connection() -> sqlite3.Connection:
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Create all tables if they don't exist."""
    conn = get_connection()
    c = conn.cursor()
    c.executescript("""
        CREATE TABLE IF NOT EXISTS clients (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            name        TEXT NOT NULL,
            industry    TEXT,
            contact     TEXT,
            email       TEXT,
            created_at  TEXT DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS engagements (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            client_id       INTEGER NOT NULL REFERENCES clients(id),
            title           TEXT NOT NULL,
            scope           TEXT,
            start_date      TEXT,
            end_date        TEXT,
            pentest_type    TEXT,
            status          TEXT DEFAULT 'In Progress',
            created_at      TEXT DEFAULT (datetime('now')),
            updated_at      TEXT DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS findings (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            engagement_id   INTEGER NOT NULL REFERENCES engagements(id),
            tool            TEXT,
            title           TEXT,
            severity        TEXT,
            description     TEXT,
            recommendation  TEXT,
            affected_host   TEXT,
            affected_url    TEXT,
            raw_data        TEXT,
            status          TEXT DEFAULT 'Open',
            retest_status   TEXT DEFAULT 'Not Tested',
            retest_date     TEXT,
            retest_notes    TEXT,
            created_at      TEXT DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS reports (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            engagement_id   INTEGER NOT NULL REFERENCES engagements(id),
            pentest_company TEXT,
            pentesters      TEXT,
            template        TEXT DEFAULT 'professional',
            executive_summary TEXT,
            methodology     TEXT,
            metadata        TEXT,
            output_path     TEXT,
            generated_at    TEXT DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS raw_scans (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            engagement_id   INTEGER NOT NULL REFERENCES engagements(id),
            tool            TEXT NOT NULL,
            raw_output      TEXT,
            parsed_json     TEXT,
            imported_at     TEXT DEFAULT (datetime('now'))
        );
    """)
    conn.commit()
    conn.close()


# ── Client CRUD ──────────────────────────────────────────────────────────────

def create_client(name: str, industry: str = "", contact: str = "", email: str = "") -> int:
    conn = get_connection()
    c = conn.cursor()
    c.execute("INSERT INTO clients (name, industry, contact, email) VALUES (?,?,?,?)",
              (name, industry, contact, email))
    conn.commit()
    rid = c.lastrowid
    conn.close()
    return rid


def list_clients() -> List[dict]:
    conn = get_connection()
    rows = conn.execute("SELECT * FROM clients ORDER BY created_at DESC").fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_client(client_id: int) -> Optional[dict]:
    conn = get_connection()
    row = conn.execute("SELECT * FROM clients WHERE id=?", (client_id,)).fetchone()
    conn.close()
    return dict(row) if row else None


# ── Engagement CRUD ───────────────────────────────────────────────────────────

def create_engagement(client_id: int, title: str, scope: str = "", start_date: str = "",
                      end_date: str = "", pentest_type: str = "Web Application") -> int:
    conn = get_connection()
    c = conn.cursor()
    c.execute("""INSERT INTO engagements (client_id, title, scope, start_date, end_date, pentest_type)
                 VALUES (?,?,?,?,?,?)""",
              (client_id, title, scope, start_date, end_date, pentest_type))
    conn.commit()
    rid = c.lastrowid
    conn.close()
    return rid


def list_engagements(client_id: Optional[int] = None) -> List[dict]:
    conn = get_connection()
    if client_id:
        rows = conn.execute(
            """SELECT e.*, c.name as client_name FROM engagements e
               JOIN clients c ON e.client_id=c.id WHERE e.client_id=? ORDER BY e.created_at DESC""",
            (client_id,)).fetchall()
    else:
        rows = conn.execute(
            """SELECT e.*, c.name as client_name FROM engagements e
               JOIN clients c ON e.client_id=c.id ORDER BY e.created_at DESC""").fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_engagement(engagement_id: int) -> Optional[dict]:
    conn = get_connection()
    row = conn.execute(
        """SELECT e.*, c.name as client_name FROM engagements e
           JOIN clients c ON e.client_id=c.id WHERE e.id=?""",
        (engagement_id,)).fetchone()
    conn.close()
    return dict(row) if row else None


def update_engagement_status(engagement_id: int, status: str):
    conn = get_connection()
    conn.execute("UPDATE engagements SET status=?, updated_at=datetime('now') WHERE id=?",
                 (status, engagement_id))
    conn.commit()
    conn.close()


# ── Findings CRUD ─────────────────────────────────────────────────────────────

def add_finding(engagement_id: int, finding: dict) -> int:
    conn = get_connection()
    c = conn.cursor()
    c.execute("""INSERT INTO findings
                 (engagement_id, tool, title, severity, description, recommendation,
                  affected_host, affected_url, raw_data)
                 VALUES (?,?,?,?,?,?,?,?,?)""",
              (engagement_id,
               finding.get("tool", ""),
               finding.get("title", ""),
               finding.get("severity", "Info"),
               finding.get("description", ""),
               finding.get("recommendation", ""),
               finding.get("affected_host", finding.get("host", "")),
               finding.get("affected_url", finding.get("url", finding.get("uri", ""))),
               json.dumps(finding)))
    conn.commit()
    rid = c.lastrowid
    conn.close()
    return rid


def get_findings(engagement_id: int, severity: Optional[str] = None) -> List[dict]:
    conn = get_connection()
    if severity:
        rows = conn.execute(
            "SELECT * FROM findings WHERE engagement_id=? AND severity=? ORDER BY severity",
            (engagement_id, severity)).fetchall()
    else:
        rows = conn.execute(
            """SELECT * FROM findings WHERE engagement_id=?
               ORDER BY CASE severity
                   WHEN 'Critical' THEN 1 WHEN 'High' THEN 2
                   WHEN 'Medium' THEN 3 WHEN 'Low' THEN 4 ELSE 5 END""",
            (engagement_id,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def update_finding(finding_id: int, updates: dict):
    conn = get_connection()
    allowed = [
        # Core fields
        "title", "severity", "description", "recommendation",
        "affected_host", "affected_url", "status",
        # Retest
        "retest_status", "retest_date", "retest_notes",
        # Scoring
        "risk_score", "risk_label", "score_breakdown",
        "score_override", "score_override_note",
        # CVSS
        "cvss_score", "cvss_vector",
        # Metadata
        "tags", "evidence", "fingerprint",
    ]
    filtered = {k: updates[k] for k in updates if k in allowed}
    if not filtered:
        conn.close()
        return
    sets = ", ".join(f"{k}=?" for k in filtered)
    vals = list(filtered.values()) + [finding_id]
    conn.execute(f"UPDATE findings SET {sets} WHERE id=?", vals)
    conn.commit()
    conn.close()


def delete_finding(finding_id: int):
    conn = get_connection()
    conn.execute("DELETE FROM findings WHERE id=?", (finding_id,))
    conn.commit()
    conn.close()


# ── Raw Scans ─────────────────────────────────────────────────────────────────

def store_raw_scan(engagement_id: int, tool: str, raw: str, parsed: dict) -> int:
    conn = get_connection()
    c = conn.cursor()
    # Serialize only the JSON-safe parts (raw_findings and summary)
    safe = {
        "tool": parsed.get("tool", tool),
        "raw_findings": parsed.get("raw_findings", []),
        "summary": parsed.get("summary", {}),
    }
    c.execute("INSERT INTO raw_scans (engagement_id, tool, raw_output, parsed_json) VALUES (?,?,?,?)",
              (engagement_id, tool, raw, json.dumps(safe)))
    conn.commit()
    rid = c.lastrowid
    conn.close()
    return rid


def get_raw_scans(engagement_id: int) -> List[dict]:
    conn = get_connection()
    rows = conn.execute("SELECT * FROM raw_scans WHERE engagement_id=?", (engagement_id,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


# ── Reports ───────────────────────────────────────────────────────────────────

def save_report_record(engagement_id: int, meta: dict, output_path: str) -> int:
    conn = get_connection()
    c = conn.cursor()
    c.execute("""INSERT INTO reports
                 (engagement_id, pentest_company, pentesters, template,
                  executive_summary, methodology, metadata, output_path)
                 VALUES (?,?,?,?,?,?,?,?)""",
              (engagement_id,
               meta.get("company", ""),
               json.dumps(meta.get("pentesters", [])),
               meta.get("template", "professional"),
               meta.get("executive_summary", ""),
               meta.get("methodology", ""),
               json.dumps(meta),
               output_path))
    conn.commit()
    rid = c.lastrowid
    conn.close()
    return rid


def list_reports(engagement_id: Optional[int] = None) -> List[dict]:
    conn = get_connection()
    if engagement_id:
        rows = conn.execute("SELECT * FROM reports WHERE engagement_id=? ORDER BY generated_at DESC",
                            (engagement_id,)).fetchall()
    else:
        rows = conn.execute("SELECT * FROM reports ORDER BY generated_at DESC").fetchall()
    conn.close()
    return [dict(r) for r in rows]


# ── Retest helpers ────────────────────────────────────────────────────────────

def get_open_findings_for_retest(client_id: int) -> List[dict]:
    """Get all findings from previous engagements for a client to track retest."""
    conn = get_connection()
    rows = conn.execute("""
        SELECT f.*, e.title as engagement_title, e.start_date
        FROM findings f
        JOIN engagements e ON f.engagement_id=e.id
        WHERE e.client_id=? AND f.status='Open'
        ORDER BY f.severity, e.created_at DESC
    """, (client_id,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


# ── Stats ─────────────────────────────────────────────────────────────────────

def get_engagement_stats(engagement_id: int) -> dict:
    conn = get_connection()
    total = conn.execute("SELECT COUNT(*) FROM findings WHERE engagement_id=?", (engagement_id,)).fetchone()[0]
    severity_counts = {}
    for sev in ["Critical", "High", "Medium", "Low", "Info"]:
        cnt = conn.execute(
            "SELECT COUNT(*) FROM findings WHERE engagement_id=? AND severity=?",
            (engagement_id, sev)).fetchone()[0]
        severity_counts[sev] = cnt
    tools_used = [r[0] for r in conn.execute(
        "SELECT DISTINCT tool FROM raw_scans WHERE engagement_id=?", (engagement_id,)).fetchall()]
    conn.close()
    return {"total_findings": total, "by_severity": severity_counts, "tools_used": tools_used}
