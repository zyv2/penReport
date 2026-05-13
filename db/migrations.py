"""
db/migrations.py — Safe SQLite schema migration system.
Each migration is keyed by a version number. The DB tracks which
migrations have been applied in the `schema_version` table.
Running migrate() is idempotent — safe to call on every startup.
"""

import sqlite3
from db.database import get_connection

# ── Migration definitions ─────────────────────────────────────────────────────
# Each entry: (version_int, description, sql_statements_list)

MIGRATIONS = [
    (1, "Initial schema (handled by init_db)", []),   # baseline — init_db covers this

    (2, "Add cvss_score and cvss_vector to findings", [
        "ALTER TABLE findings ADD COLUMN cvss_score REAL",
        "ALTER TABLE findings ADD COLUMN cvss_vector TEXT",
    ]),

    (3, "Add fingerprint column to findings for dedup tracking", [
        "ALTER TABLE findings ADD COLUMN fingerprint TEXT",
    ]),

    (4, "Add tags column to findings (comma-separated free-text labels)", [
        "ALTER TABLE findings ADD COLUMN tags TEXT DEFAULT ''",
    ]),

    (5, "Add evidence column (path or base64 screenshot reference)", [
        "ALTER TABLE findings ADD COLUMN evidence TEXT DEFAULT ''",
    ]),

    (6, "Add notes column to engagements", [
        "ALTER TABLE engagements ADD COLUMN notes TEXT DEFAULT ''",
    ]),

    (7, "Add version column to clients (track which version of their app was tested)", [
        "ALTER TABLE clients ADD COLUMN app_version TEXT DEFAULT ''",
    ]),

    (8, "Add bulk_status_updated_at to engagements", [
        "ALTER TABLE engagements ADD COLUMN bulk_closed_at TEXT",
    ]),

    (9, "Add scan_command column to raw_scans (capture exact command run)", [
        "ALTER TABLE raw_scans ADD COLUMN scan_command TEXT DEFAULT ''",
    ]),

    (10, "Index frequently-queried columns", [
        "CREATE INDEX IF NOT EXISTS idx_findings_engagement ON findings(engagement_id)",
        "CREATE INDEX IF NOT EXISTS idx_findings_severity   ON findings(severity)",
        "CREATE INDEX IF NOT EXISTS idx_findings_status     ON findings(status)",
        "CREATE INDEX IF NOT EXISTS idx_raw_scans_engagement ON raw_scans(engagement_id)",
        "CREATE INDEX IF NOT EXISTS idx_engagements_client  ON engagements(client_id)",
    ]),

    (11, "Add risk scoring columns to findings", [
        "ALTER TABLE findings ADD COLUMN risk_score REAL",
        "ALTER TABLE findings ADD COLUMN risk_label TEXT DEFAULT ''",
        "ALTER TABLE findings ADD COLUMN score_breakdown TEXT DEFAULT ''",
        "ALTER TABLE findings ADD COLUMN score_override REAL",
        "ALTER TABLE findings ADD COLUMN score_override_note TEXT DEFAULT ''",
    ]),
]


def _ensure_version_table(conn: sqlite3.Connection):
    conn.execute("""
        CREATE TABLE IF NOT EXISTS schema_version (
            version     INTEGER PRIMARY KEY,
            description TEXT,
            applied_at  TEXT DEFAULT (datetime('now'))
        )
    """)
    conn.commit()


def _applied_versions(conn: sqlite3.Connection) -> set:
    rows = conn.execute("SELECT version FROM schema_version").fetchall()
    return {r[0] for r in rows}


def migrate(verbose: bool = False):
    """
    Apply all pending migrations. Safe to call on every app startup.
    Skips already-applied versions. Rolls back on error.
    """
    conn = get_connection()
    _ensure_version_table(conn)
    applied = _applied_versions(conn)

    pending = [(v, d, stmts) for v, d, stmts in MIGRATIONS if v not in applied]
    if not pending:
        conn.close()
        return 0  # nothing to do

    applied_count = 0
    for version, description, statements in sorted(pending, key=lambda x: x[0]):
        try:
            for sql in statements:
                try:
                    conn.execute(sql)
                except sqlite3.OperationalError as e:
                    # Column/index already exists → safe to ignore
                    if "duplicate column" in str(e).lower() or "already exists" in str(e).lower():
                        pass
                    else:
                        raise

            conn.execute(
                "INSERT INTO schema_version (version, description) VALUES (?, ?)",
                (version, description)
            )
            conn.commit()
            applied_count += 1
            if verbose:
                print(f"  ✔ Migration {version}: {description}")
        except Exception as e:
            conn.rollback()
            if verbose:
                print(f"  ✗ Migration {version} failed: {e}")
            # Continue with other migrations — don't let one failure block the rest

    conn.close()
    return applied_count


def migration_status() -> list:
    """Return list of (version, description, applied_at) for all applied migrations."""
    conn = get_connection()
    _ensure_version_table(conn)
    rows = conn.execute(
        "SELECT version, description, applied_at FROM schema_version ORDER BY version"
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]
