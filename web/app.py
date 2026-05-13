"""
web/app.py — Flask web interface for PenReport
Run: python3 web/app.py
Access: http://localhost:5000
"""

import sys
import os
import json
from datetime import datetime
from flask import Flask, request, jsonify, send_file, redirect, url_for, Response

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from db.database import (
    init_db, create_client, list_clients, get_client,
    create_engagement, list_engagements, get_engagement, update_engagement_status,
    add_finding, get_findings, update_finding, delete_finding,
    store_raw_scan, get_raw_scans, get_engagement_stats, save_report_record,
    list_reports, get_open_findings_for_retest
)
from parsers import parse_output, auto_detect_tool
from reports.generator import generate_report, TEMPLATES

app = Flask(__name__)
REPORTS_DIR = os.path.expanduser("~/.penreport/reports")
os.makedirs(REPORTS_DIR, exist_ok=True)

# ── API Routes ────────────────────────────────────────────────────────────────

@app.route("/api/clients", methods=["GET"])
def api_clients():
    return jsonify(list_clients())

@app.route("/api/clients", methods=["POST"])
def api_client_create():
    d = request.json
    cid = create_client(d["name"], d.get("industry",""), d.get("contact",""), d.get("email",""))
    return jsonify({"id": cid})

@app.route("/api/engagements", methods=["GET"])
def api_engagements():
    client_id = request.args.get("client_id", type=int)
    return jsonify(list_engagements(client_id))

@app.route("/api/engagements", methods=["POST"])
def api_engagement_create():
    d = request.json
    eid = create_engagement(
        d["client_id"], d["title"], d.get("scope",""),
        d.get("start_date",""), d.get("end_date",""), d.get("pentest_type","Web Application")
    )
    return jsonify({"id": eid})

@app.route("/api/engagements/<int:eid>", methods=["GET"])
def api_engagement_get(eid):
    e = get_engagement(eid)
    if not e:
        return jsonify({"error": "Not found"}), 404
    stats = get_engagement_stats(eid)
    e["stats"] = stats
    return jsonify(e)

@app.route("/api/import", methods=["POST"])
def api_import():
    # Safely parse engagement_id — may arrive as empty string if no engagement selected
    raw_eid = request.form.get("engagement_id", "").strip()
    if not raw_eid or not raw_eid.isdigit():
        return jsonify({"error": "No engagement selected. Please create or select an engagement first."}), 400
    engagement_id = int(raw_eid)

    # Verify the engagement actually exists
    if not get_engagement(engagement_id):
        return jsonify({"error": f"Engagement #{engagement_id} not found."}), 404

    tool = request.form.get("tool", "auto")

    if "file" in request.files and request.files["file"].filename:
        raw_content = request.files["file"].read().decode("utf-8", errors="ignore")
    elif request.form.get("raw_content"):
        raw_content = request.form.get("raw_content")
    else:
        return jsonify({"error": "No content provided. Upload a file or paste raw output."}), 400

    if not raw_content.strip():
        return jsonify({"error": "File is empty."}), 400

    if tool == "auto":
        tool = auto_detect_tool(raw_content)
        if tool == "unknown":
            # Still try to parse — return a warning instead of crashing
            tool = "unknown"

    result = parse_output(raw_content, tool)
    findings = result.get("raw_findings", [])
    store_raw_scan(engagement_id, tool, raw_content, result)

    added_ids = []
    for f in findings:
        fid = add_finding(engagement_id, f)
        added_ids.append(fid)

    return jsonify({
        "tool": tool,
        "findings_added": len(added_ids),
        "summary": result.get("summary", {}),
        "finding_ids": added_ids,
        "warning": "Tool could not be auto-detected. Please specify the tool manually." if tool == "unknown" else None,
    })

@app.route("/api/findings/<int:eid>", methods=["GET"])
def api_findings(eid):
    return jsonify(get_findings(eid))

@app.route("/api/findings/<int:fid>", methods=["PUT"])
def api_finding_update(fid):
    updates = request.json
    update_finding(fid, updates)
    return jsonify({"ok": True})

@app.route("/api/findings/<int:fid>", methods=["DELETE"])
def api_finding_delete(fid):
    delete_finding(fid)
    return jsonify({"ok": True})

@app.route("/api/report/generate", methods=["POST"])
def api_report_generate():
    d = request.json
    engagement_id = d["engagement_id"]
    engagement = get_engagement(engagement_id)
    if not engagement:
        return jsonify({"error": "Engagement not found"}), 404

    findings = get_findings(engagement_id)
    template = d.get("template", "professional")
    deduplicate = d.get("deduplicate", True)
    export_pdf_flag = d.get("export_pdf", False)

    meta = {
        "company": d.get("company", ""),
        "lead_pentester": d.get("lead_pentester", ""),
        "team": d.get("team", []),
        "executive_summary": d.get("executive_summary", ""),
        "methodology": d.get("methodology", ""),
        "template": template,
    }

    filename = f"report_{engagement_id}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
    output_path = os.path.join(REPORTS_DIR, filename)
    generate_report(meta, findings, dict(engagement), template, output_path,
                    export_pdf_flag=export_pdf_flag, deduplicate=deduplicate)
    save_report_record(engagement_id, meta, output_path)

    pdf_filename = filename.replace(".html", ".pdf")
    pdf_exists = os.path.exists(os.path.join(REPORTS_DIR, pdf_filename))

    return jsonify({
        "ok": True,
        "filename": filename,
        "pdf_filename": pdf_filename if pdf_exists else None,
        "path": output_path,
        "findings_count": len(findings),
    })


@app.route("/api/report/export-pdf/<filename>")
def api_report_export_pdf(filename):
    """Convert an existing HTML report to PDF on demand."""
    from reports.generator import export_pdf, pdf_available
    html_path = os.path.join(REPORTS_DIR, filename)
    if not os.path.exists(html_path):
        return jsonify({"error": "HTML report not found"}), 404
    if not pdf_available():
        return jsonify({"error": "PDF export unavailable. Install weasyprint or wkhtmltopdf."}), 503
    pdf_path = export_pdf(html_path)
    if pdf_path:
        pdf_name = os.path.basename(pdf_path)
        return jsonify({"ok": True, "pdf_filename": pdf_name})
    return jsonify({"error": "PDF conversion failed"}), 500


@app.route("/api/pdf-available")
def api_pdf_available():
    from reports.generator import pdf_available
    return jsonify({"available": pdf_available()})


@app.route("/api/findings/<int:eid>/cvss", methods=["GET"])
def api_findings_cvss(eid):
    """Return findings enriched with full risk scores (CVSS + exploitability + impact + exposure)."""
    findings = get_findings(eid)
    try:
        from shared.scoring import batch_score_findings
        findings = batch_score_findings(findings)
    except Exception:
        # Fallback to CVSS-only enrichment
        try:
            from shared.utils import enrich_findings
            findings = enrich_findings(findings)
        except Exception:
            pass
    return jsonify(findings)


@app.route("/api/findings/<int:fid>/score", methods=["GET"])
def api_finding_score(fid):
    """Return a single finding with its full risk score breakdown."""
    from db.database import get_connection
    conn = get_connection()
    row  = conn.execute("SELECT * FROM findings WHERE id=?", (fid,)).fetchone()
    conn.close()
    if not row:
        return jsonify({"error": "Not found"}), 404
    f = dict(row)
    try:
        from shared.scoring import compute_risk_score
        f = compute_risk_score(f)
    except Exception as e:
        f["error"] = str(e)
    return jsonify(f)


@app.route("/api/findings/<int:fid>/score/override", methods=["PUT"])
def api_finding_score_override(fid):
    """
    Allow pentester to override the computed risk score.
    Body: { score: float, note: str }
    The original computed score is preserved; the override is stored separately.
    """
    d = request.json or {}
    raw_score = d.get("score")
    note      = (d.get("note") or "").strip()

    # Validate
    if raw_score is None:
        return jsonify({"error": "score is required (float 0.0–10.0)"}), 400
    try:
        score = float(raw_score)
        if not (0.0 <= score <= 10.0):
            raise ValueError
    except (ValueError, TypeError):
        return jsonify({"error": "score must be a number between 0.0 and 10.0"}), 400

    from shared.scoring import _risk_label, _risk_color
    update_finding(fid, {
        "score_override":      score,
        "score_override_note": note,
        "risk_score":          score,
        "risk_label":          _risk_label(score),
    })
    return jsonify({
        "ok":    True,
        "score": score,
        "label": _risk_label(score),
        "color": _risk_color(score),
        "note":  note,
    })


@app.route("/api/findings/<int:fid>/score/reset", methods=["DELETE"])
def api_finding_score_reset(fid):
    """Remove a manual score override and revert to the computed score."""
    from db.database import get_connection
    conn = get_connection()
    row  = conn.execute("SELECT * FROM findings WHERE id=?", (fid,)).fetchone()
    conn.close()
    if not row:
        return jsonify({"error": "Not found"}), 404

    f = dict(row)
    f["score_override"]      = None
    f["score_override_note"] = ""

    try:
        from shared.scoring import compute_risk_score, _risk_label
        f = compute_risk_score(f)
        update_finding(fid, {
            "score_override":      None,
            "score_override_note": "",
            "risk_score":          f["risk_score"],
            "risk_label":          f["risk_label"],
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500

    return jsonify({"ok": True, "risk_score": f["risk_score"], "risk_label": f["risk_label"]})


@app.route("/api/findings/<int:eid>/score-all", methods=["POST"])
def api_score_all(eid):
    """
    Batch-compute and persist risk scores for all findings in an engagement.
    Skips findings that already have a manual override.
    """
    findings = get_findings(eid)
    if not findings:
        return jsonify({"ok": True, "scored": 0, "total": 0})

    try:
        from shared.scoring import compute_risk_score
        import json as _json
        from db.database import get_connection
        scored = 0
        for f in findings:
            if f.get("score_override") is not None:
                continue  # respect manual overrides
            f = compute_risk_score(f)
            # Only update non-None values to avoid SQL errors
            updates = {
                "risk_score":  f.get("risk_score"),
                "risk_label":  f.get("risk_label") or "",
                "score_breakdown": _json.dumps(f.get("score_breakdown") or {}),
                "cvss_score":  f.get("cvss_score"),
                "cvss_vector": f.get("cvss_vector") or "",
            }
            # Filter out None values
            updates = {k: v for k, v in updates.items() if v is not None}
            if updates:
                update_finding(f["id"], updates)
            scored += 1
        return jsonify({"ok": True, "scored": scored, "total": len(findings)})
    except Exception as e:
        import traceback
        return jsonify({"error": str(e), "trace": traceback.format_exc()[-300:]}), 500


@app.route("/api/findings/<int:eid>/deduplicate", methods=["POST"])
def api_deduplicate(eid):
    """Deduplicate findings for an engagement in-place."""
    findings = get_findings(eid)
    try:
        from shared.utils import deduplicate_findings
        from db.database import delete_finding
        unique, removed_count = deduplicate_findings(findings)
        unique_ids = {f["id"] for f in unique}
        for f in findings:
            if f["id"] not in unique_ids:
                delete_finding(f["id"])
        return jsonify({"ok": True, "removed": removed_count, "remaining": len(unique)})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ── Scan Launcher routes ──────────────────────────────────────────────────────

@app.route("/api/launcher/tools")
def api_launcher_tools():
    """
    Return full tool registry — definitions, default commands, install status.
    The UI uses this to build the launcher form.
    """
    from shared.launcher import TOOL_REGISTRY, get_all_tool_statuses
    statuses = get_all_tool_statuses()
    tools = []
    for name, reg in TOOL_REGISTRY.items():
        st = statuses.get(name, {"installed": False, "path": "", "version": ""})
        tools.append({
            "name":             name,
            "label":            reg["label"],
            "description":      reg["description"],
            "icon":             reg["icon"],
            "category":         reg["category"],
            "hint":             reg["hint"],
            "wstg":             reg["wstg"],
            "default_flags":    reg["default_flags"],
            "command_template": reg["command_template"],
            "requires_token":   reg["requires_token"],
            "install":          reg["install"],
            "installed":        st["installed"],
            "path":             st["path"],
            "version":          st["version"],
        })
    return jsonify(tools)


@app.route("/api/launcher/preview", methods=["POST"])
def api_launcher_preview():
    """
    Preview the exact command that will be run without executing it.
    Body: { tool, target, custom_flags, token }
    """
    from shared.launcher import build_command
    d = request.json or {}
    tool   = d.get("tool", "")
    target = d.get("target", "").strip()
    flags  = d.get("custom_flags", "")
    token  = d.get("token", "")

    if not tool:   return jsonify({"error": "tool is required"}), 400
    if not target: return jsonify({"error": "target is required"}), 400

    try:
        built = build_command(tool, target, flags, token)
        return jsonify({"ok": True, "command": built["display"]})
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@app.route("/api/launcher/launch", methods=["POST"])
def api_launcher_launch():
    """
    Launch one or more tools as background jobs.
    Body: {
        engagement_id: int,
        tools: [
            { tool, target, custom_flags, token, enabled }
            ...
        ]
    }
    Returns: { session_id, job_ids: [...] }
    """
    import uuid
    from shared.launcher import launch_session

    d = request.json or {}
    raw_eid = str(d.get("engagement_id", "")).strip()
    if not raw_eid or not raw_eid.isdigit():
        return jsonify({"error": "engagement_id is required"}), 400
    eid = int(raw_eid)
    if not get_engagement(eid):
        return jsonify({"error": f"Engagement #{eid} not found"}), 404

    tools_config = d.get("tools", [])
    enabled = [t for t in tools_config if t.get("enabled") and t.get("target", "").strip()]
    if not enabled:
        return jsonify({"error": "No tools enabled or no target specified"}), 400

    session_id = str(uuid.uuid4())[:8]
    job_ids    = launch_session(session_id, tools_config, eid)

    return jsonify({
        "ok":        True,
        "session_id": session_id,
        "job_ids":   job_ids,
        "launched":  len(job_ids),
    })


@app.route("/api/launcher/job/<job_id>")
def api_launcher_job(job_id):
    """Poll a single job's status and output."""
    from shared.launcher import get_job
    job = get_job(job_id)
    if not job:
        return jsonify({"error": "Job not found"}), 404

    # Only return the last N lines to keep responses small
    lines = job.get("output_lines", [])
    after = request.args.get("after", type=int, default=0)
    return jsonify({
        "job_id":        job["job_id"],
        "tool":          job["tool"],
        "status":        job["status"],
        "command":       job["command"],
        "findings_added": job["findings_added"],
        "error":         job["error"],
        "start_time":    job["start_time"],
        "end_time":      job["end_time"],
        "returncode":    job["returncode"],
        "new_lines":     lines[after:],
        "total_lines":   len(lines),
    })


@app.route("/api/launcher/session/<session_id>")
def api_launcher_session(session_id):
    """Return status of all jobs in a session."""
    from shared.launcher import get_jobs_for_session
    jobs = get_jobs_for_session(session_id)
    if not jobs:
        return jsonify({"error": "Session not found"}), 404

    total_findings = sum(j["findings_added"] for j in jobs)
    statuses       = {j["status"] for j in jobs}
    all_done       = all(j["status"] in ("done", "error", "skipped") for j in jobs)

    return jsonify({
        "session_id":     session_id,
        "jobs":           jobs,
        "total_findings": total_findings,
        "all_done":       all_done,
        "statuses":       list(statuses),
    })


@app.route("/api/reports", methods=["GET"])
def api_reports():
    eid = request.args.get("engagement_id", type=int)
    return jsonify(list_reports(eid))

@app.route("/api/report/download/<filename>")
def api_report_download(filename):
    path = os.path.join(REPORTS_DIR, filename)
    if not os.path.exists(path):
        return "Not found", 404
    return send_file(path, as_attachment=True, download_name=filename)

@app.route("/api/report/view/<filename>")
def api_report_view(filename):
    path = os.path.join(REPORTS_DIR, filename)
    if not os.path.exists(path):
        return "Not found", 404
    return send_file(path)

@app.route("/api/retest/<int:client_id>", methods=["GET"])
def api_retest(client_id):
    return jsonify(get_open_findings_for_retest(client_id))

@app.route("/api/retest/<int:fid>", methods=["PUT"])
def api_retest_update(fid):
    d = request.json
    update_finding(fid, {
        "retest_status": d.get("retest_status", "Not Tested"),
        "retest_date": datetime.now().strftime("%Y-%m-%d"),
        "retest_notes": d.get("retest_notes", ""),
        "status": "Closed" if d.get("retest_status") == "Fixed" else "Open",
    })
    return jsonify({"ok": True})


# ── Session Management PT routes ──────────────────────────────────────────────

# Active scan jobs: { job_id: { status, progress, result, error } }
_session_jobs: dict = {}
_session_jobs_lock = __import__("threading").Lock()


@app.route("/api/session-pt/scan", methods=["POST"])
def api_session_pt_scan():
    """
    Start an async session management PT scan.
    Body: { target, engagement_id, timeout? }
    Returns: { job_id }
    """
    import threading, uuid
    d = request.json or {}
    target = (d.get("target") or "").strip()
    if not target:
        return jsonify({"error": "target is required"}), 400

    raw_eid = str(d.get("engagement_id", "")).strip()
    if not raw_eid or not raw_eid.isdigit():
        return jsonify({"error": "engagement_id is required"}), 400
    eid = int(raw_eid)
    if not get_engagement(eid):
        return jsonify({"error": f"Engagement #{eid} not found"}), 404

    timeout = int(d.get("timeout", 10))
    job_id  = str(uuid.uuid4())[:8]

    with _session_jobs_lock:
        _session_jobs[job_id] = {
            "status":   "running",
            "progress": 0,
            "step":     "Starting…",
            "result":   None,
            "error":    None,
            "target":   target,
            "eid":      eid,
        }

    def run_scan():
        try:
            sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
            from shared.session_pt.engine import SessionPTEngine

            def on_progress(step, pct):
                with _session_jobs_lock:
                    if job_id in _session_jobs:
                        _session_jobs[job_id]["progress"] = pct
                        _session_jobs[job_id]["step"]     = step

            engine = SessionPTEngine(target, timeout=timeout, progress_callback=on_progress)

            # Inject optional credentials for authenticated checks
            if d.get("username") and d.get("password"):
                engine.credentials = {
                    d.get("username_field", "username"): d.get("username"),
                    d.get("password_field", "password"): d.get("password"),
                }
                engine._login_path_override = d.get("login_path", "/login")

            result = engine.run()

            # Store findings into DB
            imported = 0
            for f in result.raw_findings:
                add_finding(eid, f)
                imported += 1

            store_raw_scan(eid, "session_pt",
                           json.dumps({"target": target, "scan_date": result.scan_date}),
                           {"tool": "session_pt",
                            "raw_findings": result.raw_findings,
                            "summary": result.summary()})

            with _session_jobs_lock:
                _session_jobs[job_id]["status"]   = "done"
                _session_jobs[job_id]["progress"] = 100
                _session_jobs[job_id]["result"]   = {
                    "findings":    len(result.raw_findings),
                    "summary":     result.summary(),
                    "info":        result.info,
                    "errors":      result.errors,
                    "imported":    imported,
                }
        except Exception as e:
            import traceback
            with _session_jobs_lock:
                _session_jobs[job_id]["status"] = "error"
                _session_jobs[job_id]["error"]  = str(e)

    threading.Thread(target=run_scan, daemon=True).start()
    return jsonify({"job_id": job_id, "target": target})


@app.route("/api/session-pt/status/<job_id>")
def api_session_pt_status(job_id):
    with _session_jobs_lock:
        job = _session_jobs.get(job_id)
    if not job:
        return jsonify({"error": "Job not found"}), 404
    return jsonify(job)


@app.route("/api/session-pt/checks")
def api_session_pt_checks():
    """Return the list of checks with descriptions — used to populate the UI checklist."""
    checks = [
        {"id": "SESS-01", "name": "Cookie Attributes",
         "desc": "HttpOnly, Secure, SameSite, autocomplete flags on all cookies"},
        {"id": "SESS-02", "name": "Cookie Scope",
         "desc": "Domain/Path over-scoping — subdomain leakage"},
        {"id": "SESS-03", "name": "Token in URL",
         "desc": "Session tokens in query strings, hrefs, or Referer"},
        {"id": "SESS-04", "name": "Session Fixation",
         "desc": "Token must change after authentication (supply creds for full test)"},
        {"id": "SESS-05", "name": "CSRF Protection",
         "desc": "CSRF tokens in POST forms, SameSite cookie, CORS policy"},
        {"id": "SESS-06", "name": "Token Entropy",
         "desc": "Token length, charset, bit-strength estimation"},
        {"id": "SESS-07", "name": "Session Timeout",
         "desc": "Idle/absolute timeout — guidance for manual verification"},
        {"id": "SESS-08", "name": "Concurrent Sessions",
         "desc": "Manual test steps for concurrent session policy"},
        {"id": "SESS-09", "name": "Logout Completeness",
         "desc": "Server-side session invalidation on logout"},
        {"id": "SESS-10", "name": "JWT Analysis",
         "desc": "Algorithm, expiry, claims, sensitive data, implicit flow"},
        {"id": "SESS-11", "name": "TLS / HTTPS",
         "desc": "HTTPS availability, HTTP redirect, HSTS, includeSubDomains"},
        {"id": "SESS-12", "name": "Sensitive Data in Cookies",
         "desc": "PII and credentials stored in plaintext cookie values"},
        {"id": "SESS-13", "name": "Cache-Control",
         "desc": "no-store directive on authenticated pages"},
        {"id": "SESS-14", "name": "Clickjacking",
         "desc": "X-Frame-Options and CSP frame-ancestors"},
        {"id": "SESS-15", "name": "Subdomain Cookie Leakage",
         "desc": "Domain= attribute scope too broad"},
        {"id": "SESS-16", "name": "Token Rotation",
         "desc": "Whether session token changes between requests"},
        {"id": "SESS-17", "name": "Mixed Content",
         "desc": "HTTP resources on HTTPS pages, CSP upgrade-insecure-requests"},
        {"id": "SESS-18", "name": "Referrer-Policy",
         "desc": "URL leakage via Referer header to third parties"},
        {"id": "SESS-19", "name": "CSP / XSS Protection",
         "desc": "script-src, object-src, base-uri, unsafe-inline detection"},
        {"id": "SESS-20", "name": "Credentials in Cookies",
         "desc": "Passwords, API keys, card numbers in cookie values"},
        {"id": "SESS-21", "name": "Sensitive Operations",
         "desc": "Session invalidation after password reset / 2FA changes"},
        {"id": "SESS-22", "name": "Authenticated Scan",
         "desc": "Re-run all checks with a supplied session cookie"},
    ]
    return jsonify(checks)


@app.route("/api/session-pt/history/<int:eid>")
def api_session_pt_history(eid):
    """Return past session PT scans for an engagement."""
    scans = get_raw_scans(eid)
    session_scans = []
    for s in scans:
        if s["tool"] != "session_pt":
            continue
        try:
            parsed  = json.loads(s["parsed_json"] or "{}")
            raw_out = s["raw_output"] or ""
            # raw_output for session_pt is a JSON string {"target": ..., "scan_date": ...}
            try:
                raw_dict = json.loads(raw_out)
                target = raw_dict.get("target", "")
            except Exception:
                target = raw_out[:60] if raw_out else ""
            findings_count = len(parsed.get("raw_findings", []))
        except Exception:
            target, findings_count = "", 0

        session_scans.append({
            "id":          s["id"],
            "tool":        s["tool"],
            "imported_at": s["imported_at"],
            "target":      target,
            "findings":    findings_count,
        })
    return jsonify(session_scans)


@app.route("/api/session-pt/authenticated-scan", methods=["POST"])
def api_session_pt_auth_scan():
    """
    Run an authenticated session PT scan using a supplied cookie.
    Body: { target, engagement_id, cookie_name, cookie_value, timeout? }
    """
    import threading, uuid
    d = request.json or {}
    target       = (d.get("target") or "").strip()
    cookie_name  = (d.get("cookie_name") or "").strip()
    cookie_value = (d.get("cookie_value") or "").strip()

    if not target:       return jsonify({"error": "target is required"}), 400
    if not cookie_name:  return jsonify({"error": "cookie_name is required"}), 400
    if not cookie_value: return jsonify({"error": "cookie_value is required"}), 400

    raw_eid = str(d.get("engagement_id", "")).strip()
    if not raw_eid or not raw_eid.isdigit():
        return jsonify({"error": "engagement_id is required"}), 400
    eid = int(raw_eid)
    if not get_engagement(eid):
        return jsonify({"error": f"Engagement #{eid} not found"}), 404

    timeout = int(d.get("timeout", 10))
    job_id  = "auth_" + str(uuid.uuid4())[:6]

    with _session_jobs_lock:
        _session_jobs[job_id] = {
            "status":   "running",
            "progress": 0,
            "step":     "Starting authenticated scan…",
            "result":   None,
            "error":    None,
            "target":   target,
            "eid":      eid,
        }

    def run_auth():
        try:
            def on_progress(step, pct):
                with _session_jobs_lock:
                    if job_id in _session_jobs:
                        _session_jobs[job_id]["progress"] = pct
                        _session_jobs[job_id]["step"]     = step

            on_progress("Running authenticated checks…", 10)
            from shared.session_pt.checks_extended import check_authenticated
            findings_list = check_authenticated(target, cookie_name, cookie_value, timeout)
            on_progress("Saving findings…", 90)

            imported = 0
            for f in findings_list:
                add_finding(eid, f.to_dict())
                imported += 1

            raw_findings = [f.to_dict() for f in findings_list]
            store_raw_scan(eid, "session_pt",
                           json.dumps({"target": target, "mode": "authenticated"}),
                           {"tool": "session_pt", "raw_findings": raw_findings, "summary": {}})

            with _session_jobs_lock:
                _session_jobs[job_id]["status"]   = "done"
                _session_jobs[job_id]["progress"] = 100
                _session_jobs[job_id]["result"]   = {
                    "findings": imported,
                    "summary":  {},
                    "info":     {"mode": "authenticated"},
                    "errors":   [],
                    "imported": imported,
                }
        except Exception as e:
            with _session_jobs_lock:
                _session_jobs[job_id]["status"] = "error"
                _session_jobs[job_id]["error"]  = str(e)

    threading.Thread(target=run_auth, daemon=True).start()
    return jsonify({"job_id": job_id, "target": target})


# ── Export routes ─────────────────────────────────────────────────────────────

@app.route("/api/export/<int:eid>/<fmt>")
def api_export(eid, fmt):
    """Export findings as CSV / JSON / Markdown."""
    from shared.exporter import export_findings, FORMATS
    engagement = get_engagement(eid)
    if not engagement:
        return jsonify({"error": "Not found"}), 404
    if fmt not in FORMATS:
        return jsonify({"error": f"Unknown format. Choose: {', '.join(FORMATS)}"}), 400

    findings = get_findings(eid)
    ext_map  = {"csv": "text/csv", "json": "application/json",
                "markdown": "text/plain", "md": "text/plain"}

    content  = export_findings(findings, dict(engagement), fmt=fmt)
    ext      = {"csv": ".csv", "json": ".json", "markdown": ".md", "md": ".md"}[fmt]
    filename = f"findings_{eid}_{datetime.now().strftime('%Y%m%d')}{ext}"

    from flask import Response
    return Response(
        content,
        mimetype=ext_map.get(fmt, "text/plain"),
        headers={"Content-Disposition": f"attachment; filename={filename}"}
    )


# ── Stats route ───────────────────────────────────────────────────────────────

@app.route("/api/stats/client/<int:client_id>")
def api_client_stats(client_id):
    """Return stats for all engagements under a client — used for trend chart."""
    engagements = list_engagements(client_id)
    result = []
    for e in engagements:
        s = get_engagement_stats(e["id"])
        result.append({
            "engagement_id":  e["id"],
            "title":          e["title"],
            "start_date":     e["start_date"],
            "status":         e["status"],
            "total":          s["total_findings"],
            "by_severity":    s["by_severity"],
            "tools_used":     s["tools_used"],
        })
    return jsonify(result)


# ── Config routes ─────────────────────────────────────────────────────────────

@app.route("/api/config", methods=["GET"])
def api_config_get():
    from shared.config import load as load_cfg
    return jsonify(load_cfg())

@app.route("/api/config", methods=["PUT"])
def api_config_set():
    from shared.config import load as load_cfg, save as save_cfg
    cfg = load_cfg()
    cfg.update(request.json or {})
    save_cfg(cfg)
    return jsonify({"ok": True})


# ── Engagement edit route ─────────────────────────────────────────────────────

@app.route("/api/engagements/<int:eid>", methods=["PUT"])
def api_engagement_update(eid):
    from db.database import get_connection
    d = request.json
    allowed = ["title", "scope", "start_date", "end_date",
               "pentest_type", "status", "notes"]
    updates = {k: d[k] for k in allowed if k in d}
    if not updates:
        return jsonify({"ok": True})
    conn = get_connection()
    sets = ", ".join(f"{k}=?" for k in updates)
    vals = list(updates.values()) + [eid]
    conn.execute(f"UPDATE engagements SET {sets}, updated_at=datetime('now') WHERE id=?", vals)
    conn.commit(); conn.close()
    return jsonify({"ok": True})


# ── Search route ──────────────────────────────────────────────────────────────

@app.route("/api/findings/<int:eid>/search")
def api_findings_search(eid):
    """Full-text search + filter findings."""
    q        = request.args.get("q", "").lower()
    severity = request.args.get("severity", "")
    tool     = request.args.get("tool", "")
    status   = request.args.get("status", "")

    findings = get_findings(eid)
    if q:
        findings = [f for f in findings
                    if q in (f.get("title") or "").lower()
                    or q in (f.get("description") or "").lower()
                    or q in (f.get("affected_host") or "").lower()]
    if severity:
        findings = [f for f in findings if f.get("severity") == severity]
    if tool:
        findings = [f for f in findings if f.get("tool") == tool]
    if status:
        findings = [f for f in findings if f.get("status") == status]

    return jsonify(findings)


# ── Manual finding route ──────────────────────────────────────────────────────

@app.route("/api/findings/<int:eid>/manual", methods=["POST"])
def api_finding_add_manual(eid):
    d = request.json
    if not get_engagement(eid):
        return jsonify({"error": "Engagement not found"}), 404
    finding = {
        "tool":           "manual",
        "title":          d.get("title", "Manual Finding"),
        "severity":       d.get("severity", "High"),
        "description":    d.get("description", ""),
        "recommendation": d.get("recommendation", ""),
        "affected_host":  d.get("affected_host", ""),
        "tags":           d.get("tags", ""),
    }
    fid = add_finding(eid, finding)
    return jsonify({"ok": True, "id": fid})


# ── Bulk status update ────────────────────────────────────────────────────────

@app.route("/api/findings/<int:eid>/bulk-status", methods=["POST"])
def api_bulk_status(eid):
    d = request.json
    ids        = d.get("ids", [])
    new_status = d.get("status", "Closed")
    if not ids:
        return jsonify({"error": "No IDs provided"}), 400
    for fid in ids:
        update_finding(fid, {"status": new_status})
    return jsonify({"ok": True, "updated": len(ids)})



# ── Main SPA ───────────────────────────────────────────────────────────────────

@app.route("/")
@app.route("/<path:path>")
def spa(path=""):
    # Use Response directly — render_template_string would try to parse
    # the JS template literals {{ }} as Jinja2 and crash.
    return Response(SPA_HTML, mimetype="text/html")


SPA_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>PenReport — Pentesting Report Platform</title>
<style>
@import url('https://fonts.googleapis.com/css2?family=Space+Mono:wght@400;700&family=Syne:wght@400;600;700;800&display=swap');

:root {
  --bg: #0A0C10;
  --surface: #111318;
  --surface-2: #1A1D24;
  --surface-3: #22262F;
  --border: #2A2E38;
  --text: #E2E8F0;
  --text-muted: #64748B;
  --accent: #00D9FF;
  --accent-dim: #00D9FF22;
  --green: #00E676;
  --red: #FF1744;
  --orange: #FF9100;
  --yellow: #FFD600;
  --critical: #7B0000;
  --high: #C0392B;
  --medium: #E67E22;
  --low: #27AE60;
  --mono: 'Space Mono', monospace;
  --sans: 'Syne', sans-serif;
}

* { box-sizing: border-box; margin: 0; padding: 0; }
body { font-family: var(--sans); background: var(--bg); color: var(--text); min-height: 100vh; display: flex; }

/* Sidebar */
.sidebar {
  width: 240px; min-height: 100vh; background: var(--surface);
  border-right: 1px solid var(--border); display: flex; flex-direction: column;
  position: fixed; top: 0; left: 0; z-index: 100;
}
.sidebar-logo {
  padding: 24px 20px; border-bottom: 1px solid var(--border);
  font-weight: 800; font-size: 20px; letter-spacing: -0.5px;
}
.sidebar-logo span { color: var(--accent); }
.sidebar-logo small { display: block; font-size: 10px; letter-spacing: 3px; color: var(--text-muted); font-weight: 400; margin-top: 2px; }
.nav { flex: 1; padding: 12px 0; }
.nav-section { font-size: 10px; letter-spacing: 3px; text-transform: uppercase; color: var(--text-muted); padding: 16px 20px 8px; }
.nav-item {
  display: flex; align-items: center; gap: 10px; padding: 10px 20px;
  cursor: pointer; font-size: 14px; color: var(--text-muted);
  border-left: 3px solid transparent; transition: all 0.15s;
}
.nav-item:hover { color: var(--text); background: var(--surface-2); }
.nav-item.active { color: var(--accent); border-left-color: var(--accent); background: var(--accent-dim); }
.nav-item .icon { width: 18px; text-align: center; }

/* Main content */
.main { margin-left: 240px; flex: 1; min-height: 100vh; }
.topbar {
  height: 60px; background: var(--surface); border-bottom: 1px solid var(--border);
  display: flex; align-items: center; padding: 0 32px; gap: 16px;
  position: sticky; top: 0; z-index: 50;
}
.topbar-title { font-weight: 700; font-size: 16px; flex: 1; }
.btn {
  padding: 8px 18px; border-radius: 4px; border: none; cursor: pointer;
  font-family: var(--sans); font-size: 13px; font-weight: 600; transition: all 0.15s;
}
.btn-primary { background: var(--accent); color: #000; }
.btn-primary:hover { background: #00c4e8; }
.btn-outline { background: transparent; color: var(--text); border: 1px solid var(--border); }
.btn-outline:hover { border-color: var(--accent); color: var(--accent); }
.btn-danger { background: transparent; color: var(--red); border: 1px solid var(--red); }
.btn-danger:hover { background: var(--red); color: white; }
.btn-sm { padding: 5px 12px; font-size: 12px; }

.content { padding: 32px; }

/* Cards */
.card {
  background: var(--surface); border: 1px solid var(--border); border-radius: 8px;
  overflow: hidden; margin-bottom: 20px;
}
.card-header { padding: 20px 24px; border-bottom: 1px solid var(--border); display: flex; align-items: center; justify-content: space-between; }
.card-title { font-weight: 700; font-size: 16px; }
.card-body { padding: 24px; }

/* Stat grid */
.stat-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(180px, 1fr)); gap: 16px; margin-bottom: 24px; }
.stat-card { background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 20px; }
.stat-card .stat-label { font-size: 11px; letter-spacing: 2px; text-transform: uppercase; color: var(--text-muted); margin-bottom: 8px; }
.stat-card .stat-value { font-size: 36px; font-weight: 800; font-family: var(--mono); }

/* Table */
.table-wrap { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; font-size: 14px; }
th { text-align: left; padding: 12px 16px; font-size: 11px; letter-spacing: 2px; text-transform: uppercase; color: var(--text-muted); border-bottom: 1px solid var(--border); }
td { padding: 14px 16px; border-bottom: 1px solid var(--border); }
tr:hover td { background: var(--surface-2); }
tr:last-child td { border-bottom: none; }

/* Badges */
.badge { display: inline-block; padding: 3px 10px; border-radius: 3px; font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 1px; font-family: var(--mono); }
.badge-critical { background: var(--critical); color: white; }
.badge-high { background: var(--high); color: white; }
.badge-medium { background: var(--medium); color: white; }
.badge-low { background: var(--low); color: white; }
.badge-info { background: #1a3a5c; color: #58a6ff; }
.badge-tool { background: var(--surface-3); color: var(--text-muted); border: 1px solid var(--border); }

/* Form elements */
.form-group { margin-bottom: 20px; }
label { display: block; font-size: 12px; letter-spacing: 1px; text-transform: uppercase; color: var(--text-muted); margin-bottom: 8px; }
input, textarea, select {
  width: 100%; background: var(--surface-2); border: 1px solid var(--border);
  border-radius: 4px; padding: 10px 14px; color: var(--text); font-family: var(--sans);
  font-size: 14px; transition: border-color 0.15s;
}
input:focus, textarea:focus, select:focus { outline: none; border-color: var(--accent); }
textarea { min-height: 100px; resize: vertical; }
.form-row { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }

/* Upload zone */
.upload-zone {
  border: 2px dashed var(--border); border-radius: 8px; padding: 40px;
  text-align: center; cursor: pointer; transition: all 0.2s; position: relative;
}
.upload-zone:hover, .upload-zone.drag { border-color: var(--accent); background: var(--accent-dim); }
.upload-zone input[type=file] { position: absolute; inset: 0; opacity: 0; cursor: pointer; }
.upload-zone .icon { font-size: 40px; margin-bottom: 12px; }
.upload-zone p { color: var(--text-muted); font-size: 14px; }

/* Finding editor */
.finding-row { cursor: pointer; }
.finding-row.expanded { background: var(--surface-2); }
.finding-detail { background: var(--surface-2); padding: 20px; border-top: 1px solid var(--border); display: none; }
.finding-detail.show { display: block; }
.finding-edit-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; margin-bottom: 16px; }

/* Modal */
.modal-overlay { position: fixed; inset: 0; background: #000a; z-index: 1000; display: none; align-items: center; justify-content: center; }
.modal-overlay.show { display: flex; }
.modal { background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 32px; width: 560px; max-height: 80vh; overflow-y: auto; }
.modal h2 { font-size: 20px; font-weight: 800; margin-bottom: 24px; }
.modal-footer { display: flex; gap: 12px; justify-content: flex-end; margin-top: 24px; }

/* Notifications */
.toast { position: fixed; bottom: 24px; right: 24px; padding: 14px 20px; border-radius: 6px; font-size: 14px; z-index: 9999; display: none; }
.toast.success { background: var(--green); color: #000; }
.toast.error { background: var(--red); color: white; }

/* Import terminal */
.terminal { background: #000; border: 1px solid var(--border); border-radius: 6px; padding: 16px; font-family: var(--mono); font-size: 13px; color: var(--green); min-height: 80px; white-space: pre-wrap; margin-top: 12px; }

/* Tabs */
.tabs { display: flex; border-bottom: 1px solid var(--border); margin-bottom: 24px; }
.tab { padding: 12px 24px; cursor: pointer; font-size: 14px; color: var(--text-muted); border-bottom: 2px solid transparent; margin-bottom: -1px; }
.tab.active { color: var(--accent); border-bottom-color: var(--accent); }

/* Spinner */
.spinner { width: 20px; height: 20px; border: 2px solid var(--border); border-top-color: var(--accent); border-radius: 50%; animation: spin 0.8s linear infinite; display: inline-block; }
@keyframes spin { to { transform: rotate(360deg); } }

/* Empty state */
.empty { text-align: center; padding: 60px; color: var(--text-muted); }
.empty .icon { font-size: 48px; margin-bottom: 16px; }

/* Search bar */
.search-bar { display:flex; gap:8px; align-items:center; margin-bottom:16px; }
.search-bar input { flex:1; padding:8px 12px; font-size:13px; }
.search-bar select { width:auto; padding:8px 10px; font-size:13px; }

/* Manual finding form */
.manual-form { background:var(--surface-2); border:1px solid var(--border); border-radius:6px; padding:20px; margin-bottom:20px; }

</style>
</head>
<body>

<!-- SIDEBAR -->
<nav class="sidebar">
  <div class="sidebar-logo">Pen<span>Report</span><small>PENTEST PLATFORM</small></div>
  <div class="nav">
    <div class="nav-section">Workspace</div>
    <div class="nav-item active" onclick="showPage('dashboard')"><span class="icon">◈</span> Dashboard</div>
    <div class="nav-item" onclick="showPage('clients')"><span class="icon">🏢</span> Clients</div>
    <div class="nav-item" onclick="showPage('engagements')"><span class="icon">📋</span> Engagements</div>
    <div class="nav-section">Operations</div>
    <div class="nav-item" onclick="showPage('launcher')"><span class="icon">🚀</span> Scan Launcher</div>
    <div class="nav-item" onclick="showPage('import')"><span class="icon">⬆</span> Import Scans</div>
    <div class="nav-item" onclick="showPage('findings')"><span class="icon">🔍</span> Findings</div>
    <div class="nav-item" onclick="showPage('reports')"><span class="icon">📄</span> Reports</div>
    <div class="nav-section">Tracking</div>
    <div class="nav-item" onclick="showPage('retest')"><span class="icon">🔄</span> Retest Tracker</div>
    <div class="nav-section">Automated Scans</div>
    <div class="nav-item" onclick="showPage('sessionpt')"><span class="icon">🔐</span> Session PT</div>
    <div class="nav-section">System</div>
    <div class="nav-item" onclick="showPage('settings')"><span class="icon">⚙</span> Settings</div>
  </div>
</nav>

<!-- MAIN -->
<div class="main">
  <div class="topbar">
    <div class="topbar-title" id="topbar-title">Dashboard</div>
    <div id="topbar-actions"></div>
  </div>

  <div class="content" id="page-content"></div>
</div>

<!-- MODALS -->
<div class="modal-overlay" id="modal-overlay" onclick="if(event.target===this)closeModal()">
  <div class="modal" id="modal-body"></div>
</div>

<div class="toast" id="toast"></div>

<script>
const API = '';
let state = { clients: [], engagements: [], currentEngagement: null };

// ── API helpers ─────────────────────────────────────────────────────────────
async function api(path, opts={}) {
  const r = await fetch(API + '/api' + path, opts);
  return r.json();
}

async function post(path, data) {
  return api(path, {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(data)
  });
}

async function put(path, data) {
  return api(path, {
    method: 'PUT',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(data)
  });
}

async function del(path) {
  return api(path, { method: 'DELETE' });
}

function toast(msg, type='success') {
  const t = document.getElementById('toast');
  t.textContent = msg;
  t.className = 'toast ' + type;
  t.style.display = 'block';
  setTimeout(() => t.style.display = 'none', 3000);
}

function showModal(html) {
  document.getElementById('modal-body').innerHTML = html;
  document.getElementById('modal-overlay').classList.add('show');
}

function closeModal() {
  document.getElementById('modal-overlay').classList.remove('show');
}

function showPage(page) {
  document.querySelectorAll('.nav-item').forEach(el => el.classList.remove('active'));
  event?.currentTarget?.classList?.add('active');
  document.querySelectorAll('.nav-item').forEach(el => {
    if (el.textContent.trim().includes(page.charAt(0).toUpperCase() + page.slice(1)))
      el.classList.add('active');
  });
  PAGES[page]?.();
}

function sevBadge(s) {
  const cls = {Critical:'critical',High:'high',Medium:'medium',Low:'low',Info:'info',Information:'info'}[s]||'info';
  return `<span class="badge badge-${cls}">${s}</span>`;
}

function sevBar(stats) {
  const total = stats.total_findings || 1;
  const parts = [
    {k:'Critical',c:'#7B0000'},{k:'High',c:'#C0392B'},
    {k:'Medium',c:'#E67E22'},{k:'Low',c:'#27AE60'}
  ];
  return '<div class="sev-bar">' +
    parts.map(p => `<div style="width:${(stats.by_severity?.[p.k]||0)/total*100}%;background:${p.c}"></div>`).join('') +
  '</div>';
}

// ── DASHBOARD ────────────────────────────────────────────────────────────────
async function pageDashboard() {
  document.getElementById('topbar-title').textContent = 'Dashboard';
  document.getElementById('topbar-actions').innerHTML = '';
  const [clients, engagements] = await Promise.all([api('/clients'), api('/engagements')]);
  state.clients = clients; state.engagements = engagements;

  // Collect aggregate stats across all engagements
  let totalFindings = 0, totalCrit = 0, totalHigh = 0;
  const statsPromises = engagements.slice(0,8).map(e => api(`/engagements/${e.id}`));
  const engStats = await Promise.all(statsPromises);
  engStats.forEach(e => {
    totalFindings += e.stats?.total_findings || 0;
    totalCrit     += e.stats?.by_severity?.Critical || 0;
    totalHigh     += e.stats?.by_severity?.High || 0;
  });

  // Build severity mini-bars for recent engagements
  function miniBar(stats) {
    if (!stats) return '';
    const total = stats.total_findings || 1;
    const segs = [
      {k:'Critical',c:'#7B0000'},{k:'High',c:'#C0392B'},
      {k:'Medium',c:'#E67E22'},{k:'Low',c:'#27AE60'}
    ];
    const bars = segs.map(s => {
      const pct = Math.round((stats.by_severity?.[s.k]||0)/total*100);
      return pct > 0 ? `<div style="width:${pct}%;background:${s.c};height:6px"></div>` : '';
    }).join('');
    return `<div style="display:flex;width:120px;border-radius:3px;overflow:hidden;background:#222">${bars}</div>`;
  }

  // SVG sparkline from engagement history
  function severityDonut(stats) {
    if (!stats || !stats.total_findings) return '<span style="color:var(--text-muted);font-size:12px">No findings</span>';
    const total = stats.total_findings;
    const segs = [
      {k:'Critical',c:'#7B0000'},{k:'High',c:'#C0392B'},
      {k:'Medium',c:'#E67E22'},{k:'Low',c:'#27AE60'}
    ].filter(s => (stats.by_severity?.[s.k]||0) > 0);
    let offset = 0;
    const r = 18, circ = 2*Math.PI*r;
    const paths = segs.map(s => {
      const pct = (stats.by_severity[s.k]||0) / total;
      const dash = pct * circ;
      const p = `<circle cx="22" cy="22" r="${r}" fill="none" stroke="${s.c}" stroke-width="8"
        stroke-dasharray="${dash.toFixed(1)} ${circ.toFixed(1)}"
        stroke-dashoffset="${(-offset).toFixed(1)}" transform="rotate(-90 22 22)"/>`;
      offset += dash;
      return p;
    }).join('');
    return `<svg width="44" height="44" viewBox="0 0 44 44">
      <circle cx="22" cy="22" r="${r}" fill="none" stroke="#222" stroke-width="8"/>
      ${paths}
      <text x="22" y="26" text-anchor="middle" font-size="10" fill="var(--text)" font-weight="700">${total}</text>
    </svg>`;
  }

  const recent = engStats.slice(0, 6);
  const activeCount = engagements.filter(e=>e.status==='In Progress').length;

  document.getElementById('page-content').innerHTML = `
    <div class="stat-grid" style="grid-template-columns:repeat(4,1fr);margin-bottom:24px">
      <div class="stat-card" style="border-top:3px solid var(--accent)">
        <div class="stat-label">Clients</div>
        <div class="stat-value" style="color:var(--accent)">${clients.length}</div>
      </div>
      <div class="stat-card" style="border-top:3px solid var(--green)">
        <div class="stat-label">Engagements</div>
        <div class="stat-value" style="color:var(--green)">${engagements.length}</div>
      </div>
      <div class="stat-card" style="border-top:3px solid var(--orange)">
        <div class="stat-label">Active Now</div>
        <div class="stat-value" style="color:var(--orange)">${activeCount}</div>
      </div>
      <div class="stat-card" style="border-top:3px solid #C0392B">
        <div class="stat-label">Crit + High</div>
        <div class="stat-value" style="color:#C0392B">${totalCrit + totalHigh}</div>
        <div style="font-size:11px;color:var(--text-muted);margin-top:4px">${totalCrit} critical / ${totalHigh} high</div>
      </div>
    </div>

    <div style="display:grid;grid-template-columns:1fr 340px;gap:24px">
      <div class="card">
        <div class="card-header">
          <span class="card-title">Recent Engagements</span>
          <button class="btn btn-primary btn-sm" onclick="showPage('engagements')">All →</button>
        </div>
        <div class="table-wrap">
          <table>
            <tr><th>Client</th><th>Title</th><th>Status</th><th>Risk</th><th>Findings</th><th></th></tr>
            ${recent.length ? recent.map(e => `
            <tr>
              <td style="font-size:13px;color:var(--text-muted)">${e.client_name}</td>
              <td style="font-weight:600;font-size:14px">${e.title?.slice(0,38) || ''}</td>
              <td><span class="badge badge-tool">${e.status}</span></td>
              <td>${miniBar(e.stats)}</td>
              <td style="font-family:var(--mono);font-size:13px">${e.stats?.total_findings || 0}</td>
              <td><button class="btn btn-outline btn-sm" onclick="openEngagement(${e.id})">Open</button></td>
            </tr>`).join('') : '<tr><td colspan="6" style="text-align:center;color:var(--text-muted);padding:40px">No engagements yet — create one to get started</td></tr>'}
          </table>
        </div>
      </div>

      <div style="display:flex;flex-direction:column;gap:16px">
        <div class="card">
          <div class="card-header"><span class="card-title">Risk Distribution</span></div>
          <div class="card-body" style="display:flex;flex-wrap:wrap;gap:16px;justify-content:center">
            ${recent.slice(0,4).map(e=>`
              <div style="text-align:center">
                ${severityDonut(e.stats)}
                <div style="font-size:10px;color:var(--text-muted);margin-top:4px;max-width:60px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${e.title?.slice(0,12)}</div>
              </div>`).join('') || '<p style="color:var(--text-muted);font-size:13px;padding:20px">No data yet</p>'}
          </div>
        </div>

        <div class="card">
          <div class="card-header"><span class="card-title">Quick Actions</span></div>
          <div class="card-body" style="display:flex;flex-direction:column;gap:10px">
            <button class="btn btn-outline" style="text-align:left;justify-content:flex-start" onclick="showPage('clients');modalNewClient()">+ New Client</button>
            <button class="btn btn-outline" style="text-align:left" onclick="showPage('engagements');modalNewEngagement()">+ New Engagement</button>
            <button class="btn btn-outline" style="text-align:left" onclick="showPage('import')">⬆ Import Scans</button>
            <button class="btn btn-primary" style="text-align:left" onclick="showPage('reports')">📄 Generate Report</button>
          </div>
        </div>
      </div>
    </div>`;
}


// ── CLIENTS ────────────────────────────────────────────────────────────────
async function pageClients() {
  document.getElementById('topbar-title').textContent = 'Clients';
  document.getElementById('topbar-actions').innerHTML = '<button class="btn btn-primary" onclick="modalNewClient()">+ New Client</button>';
  const clients = await api('/clients');
  state.clients = clients;
  document.getElementById('page-content').innerHTML = `
    <div class="card">
      <div class="table-wrap">
        <table>
          <tr><th>ID</th><th>Name</th><th>Industry</th><th>Contact</th><th>Email</th><th>Since</th><th></th></tr>
          ${clients.length ? clients.map(c => `
          <tr>
            <td style="font-family:var(--mono);color:var(--text-muted)">#${c.id}</td>
            <td style="font-weight:600">${c.name}</td>
            <td>${c.industry||'—'}</td>
            <td>${c.contact||'—'}</td>
            <td>${c.email||'—'}</td>
            <td>${c.created_at?.slice(0,10)||'—'}</td>
            <td><button class="btn btn-outline btn-sm" onclick="filterEngagements(${c.id}, '${c.name}')">Engagements</button></td>
          </tr>`).join('') : '<tr><td colspan="7" style="text-align:center;color:var(--text-muted);padding:40px">No clients yet. Create one to get started.</td></tr>'}
        </table>
      </div>
    </div>`;
}

function modalNewClient() {
  showModal(`
    <h2>New Client</h2>
    <div class="form-group"><label>Organization Name *</label><input id="m-name" placeholder="ACME Corp"></div>
    <div class="form-row">
      <div class="form-group"><label>Industry</label><input id="m-industry" placeholder="Finance, Healthcare..."></div>
      <div class="form-group"><label>Contact Name</label><input id="m-contact" placeholder="John Smith"></div>
    </div>
    <div class="form-group"><label>Contact Email</label><input id="m-email" type="email"></div>
    <div class="modal-footer">
      <button class="btn btn-outline" onclick="closeModal()">Cancel</button>
      <button class="btn btn-primary" onclick="submitNewClient()">Create Client</button>
    </div>`);
}

async function submitNewClient() {
  const name = document.getElementById('m-name').value.trim();
  if (!name) { toast('Name is required', 'error'); return; }
  const r = await post('/clients', {
    name, industry: document.getElementById('m-industry').value,
    contact: document.getElementById('m-contact').value, email: document.getElementById('m-email').value
  });
  closeModal(); toast('Client created!'); pageClients();
}

// ── ENGAGEMENTS ─────────────────────────────────────────────────────────────
async function pageEngagements(filterClientId=null, filterName=null) {
  document.getElementById('topbar-title').textContent = filterName ? `Engagements — ${filterName}` : 'Engagements';
  document.getElementById('topbar-actions').innerHTML = '<button class="btn btn-primary" onclick="modalNewEngagement()">+ New Engagement</button>';
  const [engagements, clients] = await Promise.all([api('/engagements' + (filterClientId ? `?client_id=${filterClientId}` : '')), api('/clients')]);
  state.engagements = engagements; state.clients = clients;

  document.getElementById('page-content').innerHTML = `
    <div class="card">
      <div class="table-wrap">
        <table>
          <tr><th>ID</th><th>Client</th><th>Title</th><th>Type</th><th>Scope</th><th>Status</th><th>Start</th><th></th></tr>
          ${engagements.length ? engagements.map(e => `
          <tr>
            <td style="font-family:var(--mono);color:var(--text-muted)">#${e.id}</td>
            <td>${e.client_name}</td>
            <td style="font-weight:600">${e.title}</td>
            <td>${e.pentest_type}</td>
            <td style="font-size:12px;color:var(--text-muted)">${(e.scope||'—').slice(0,40)}</td>
            <td><span class="badge badge-tool">${e.status}</span></td>
            <td>${e.start_date||'—'}</td>
            <td>
              <button class="btn btn-outline btn-sm" onclick="openEngagement(${e.id})">Open</button>
            </td>
          </tr>`).join('') : '<tr><td colspan="8" style="text-align:center;color:var(--text-muted);padding:40px">No engagements yet.</td></tr>'}
        </table>
      </div>
    </div>`;
}

function filterEngagements(cid, name) {
  showPage('engagements');
  pageEngagements(cid, name);
}

async function openEngagement(eid) {
  const e = await api(`/engagements/${eid}`);
  state.currentEngagement = e;
  showPage('findings');
}

function modalNewEngagement() {
  const clientOptions = state.clients.map(c => `<option value="${c.id}">${c.name}</option>`).join('');
  showModal(`
    <h2>New Engagement</h2>
    <div class="form-group"><label>Client *</label><select id="m-client">${clientOptions}</select></div>
    <div class="form-group"><label>Engagement Title *</label><input id="m-title" placeholder="Web Application Penetration Test — Q2 2025"></div>
    <div class="form-row">
      <div class="form-group"><label>Assessment Type</label>
        <select id="m-type">
          <option>Web Application</option><option>Network / Infrastructure</option>
          <option>API Security</option><option>Mobile Application</option><option>Red Team</option>
        </select>
      </div>
      <div class="form-group"><label>Status</label>
        <select id="m-status"><option>In Progress</option><option>Completed</option><option>Pending Review</option></select>
      </div>
    </div>
    <div class="form-group"><label>Scope (IPs, URLs, domains)</label><textarea id="m-scope" style="min-height:60px"></textarea></div>
    <div class="form-row">
      <div class="form-group"><label>Start Date</label><input id="m-start" type="date"></div>
      <div class="form-group"><label>End Date</label><input id="m-end" type="date"></div>
    </div>
    <div class="modal-footer">
      <button class="btn btn-outline" onclick="closeModal()">Cancel</button>
      <button class="btn btn-primary" onclick="submitNewEngagement()">Create Engagement</button>
    </div>`);
}

async function submitNewEngagement() {
  const title = document.getElementById('m-title').value.trim();
  if (!title) { toast('Title is required', 'error'); return; }
  const r = await post('/engagements', {
    client_id: parseInt(document.getElementById('m-client').value),
    title, scope: document.getElementById('m-scope').value,
    pentest_type: document.getElementById('m-type').value,
    start_date: document.getElementById('m-start').value,
    end_date: document.getElementById('m-end').value,
  });
  closeModal(); toast('Engagement created!'); pageEngagements();
}

// ── IMPORT ───────────────────────────────────────────────────────────────────
async function pageImport() {
  document.getElementById('topbar-title').textContent = 'Import Scan Output';
  document.getElementById('topbar-actions').innerHTML = '';
  const engagements = await api('/engagements');
  state.engagements = engagements;

  // If no engagements exist at all, show a setup prompt instead
  if (!engagements.length) {
    const clients = await api('/clients');
    document.getElementById('page-content').innerHTML = `
      <div style="max-width:520px;margin:60px auto;text-align:center">
        <div style="font-size:48px;margin-bottom:20px">📋</div>
        <h2 style="font-size:22px;font-weight:700;margin-bottom:12px">No Engagement Found</h2>
        <p style="color:var(--text-muted);margin-bottom:28px;line-height:1.7">
          You need an engagement to import scans into.<br>
          ${clients.length === 0 ? 'Start by creating a client, then an engagement.' : 'Create an engagement for an existing client.'}
        </p>
        <div style="display:flex;gap:12px;justify-content:center;flex-wrap:wrap">
          ${clients.length === 0 ? `<button class="btn btn-outline" onclick="showPage('clients');modalNewClient()">+ Create Client First</button>` : ''}
          <button class="btn btn-primary" onclick="showPage('engagements');modalNewEngagement()">+ Create Engagement</button>
        </div>
      </div>`;
    return;
  }

  const engOptions = engagements.map(e => `<option value="${e.id}">${e.title} — ${e.client_name}</option>`).join('');

  document.getElementById('page-content').innerHTML = `
    <div class="tabs">
      <div class="tab active" onclick="switchTab(this,'tab-file')">Upload File</div>
      <div class="tab" onclick="switchTab(this,'tab-paste')">Paste Output</div>
      <div class="tab" onclick="switchTab(this,'tab-cmd')">CLI Commands</div>
    </div>

    <div id="tab-file" class="tab-pane">
      <div class="card">
        <div class="card-header"><span class="card-title">Upload Tool Output File</span></div>
        <div class="card-body">
          <div class="form-group"><label>Engagement *</label><select id="import-eng-file">${engOptions}</select></div>
          <div class="form-group"><label>Tool (or auto-detect)</label>
            <select id="import-tool-file">
              <option value="auto">Auto-detect</option>
              <option value="nmap">nmap</option><option value="nikto">nikto</option>
              <option value="wapiti">wapiti</option><option value="w3af">w3af</option>
              <option value="jwt_tool">jwt_tool</option>
            </select>
          </div>
          <div class="form-group">
            <label>Output File</label>
            <div class="upload-zone" id="drop-zone">
              <input type="file" id="import-file" accept=".txt,.xml,.json,.csv,.html" onchange="handleFile(this)">
              <div class="icon">📁</div>
              <p id="drop-label">Drop file here or click to browse</p>
              <p style="font-size:12px;margin-top:8px;color:var(--text-muted)">Supports: .txt .xml .json .csv</p>
            </div>
          </div>
          <button class="btn btn-primary" onclick="submitImportFile()">Import & Parse</button>
          <div class="terminal" id="import-log-file" style="display:none"></div>
        </div>
      </div>
    </div>

    <div id="tab-paste" class="tab-pane" style="display:none">
      <div class="card">
        <div class="card-header"><span class="card-title">Paste Raw Tool Output</span></div>
        <div class="card-body">
          <div class="form-group"><label>Engagement *</label><select id="import-eng-paste">${engOptions}</select></div>
          <div class="form-group"><label>Tool</label>
            <select id="import-tool-paste">
              <option value="auto">Auto-detect</option>
              <option value="nmap">nmap</option><option value="nikto">nikto</option>
              <option value="wapiti">wapiti</option><option value="w3af">w3af</option>
              <option value="jwt_tool">jwt_tool</option>
            </select>
          </div>
          <div class="form-group"><label>Paste Output</label>
            <textarea id="import-raw" style="min-height:200px;font-family:var(--mono);font-size:12px" placeholder="Paste nmap, nikto, wapiti, w3af, or jwt_tool output here..."></textarea>
          </div>
          <button class="btn btn-primary" onclick="submitImportPaste()">Import & Parse</button>
          <div class="terminal" id="import-log-paste" style="display:none"></div>
        </div>
      </div>
    </div>

    <div id="tab-cmd" class="tab-pane" style="display:none">
      <div class="card">
        <div class="card-header"><span class="card-title">CLI Pipe Commands</span></div>
        <div class="card-body">
          <p style="color:var(--text-muted);margin-bottom:20px">Use the CLI tool to pipe output directly from your terminal:</p>
          <div class="terminal" style="display:block">
# Install CLI
cp penreport/cli/penreport.py /usr/local/bin/penreport
chmod +x /usr/local/bin/penreport

# ── Pipe directly from tools ─────────────────────────
nmap -sV -sC 192.168.1.0/24 | penreport import --engagement 1 --tool nmap

nikto -h http://target.com | penreport import --engagement 1 --tool nikto

wapiti -u http://target.com -f json -o /tmp/w.json && \\
  penreport import --engagement 1 --tool wapiti --file /tmp/w.json

w3af_console -s scan.w3af > /tmp/w3af.txt && \\
  penreport import --engagement 1 --tool w3af --file /tmp/w3af.txt

python3 jwt_tool.py eyJ... -t http://target.com/api -M pb | \\
  penreport import --engagement 1 --tool jwt_tool

# ── Import from saved files ──────────────────────────
penreport import --tool nmap --file scan.xml --engagement 1
penreport import --tool wapiti --file report.json --engagement 1

# ── Full workflow ────────────────────────────────────
penreport client new
penreport engagement new --client 1
penreport findings list --engagement 1
penreport findings edit --id 3
penreport report generate --engagement 1 --template professional --open
penreport retest --client 1</div>
        </div>
      </div>
    </div>`;

  setupDrop();
}

function switchTab(el, tabId) {
  document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
  document.querySelectorAll('.tab-pane').forEach(p => p.style.display = 'none');
  el.classList.add('active');
  document.getElementById(tabId).style.display = 'block';
}

function handleFile(input) {
  if (input.files[0]) {
    document.getElementById('drop-label').textContent = '✔ ' + input.files[0].name;
  }
}

function setupDrop() {
  const zone = document.getElementById('drop-zone');
  if (!zone) return;
  zone.addEventListener('dragover', e => { e.preventDefault(); zone.classList.add('drag'); });
  zone.addEventListener('dragleave', () => zone.classList.remove('drag'));
  zone.addEventListener('drop', e => {
    e.preventDefault(); zone.classList.remove('drag');
    const file = e.dataTransfer.files[0];
    if (file) {
      document.getElementById('import-file').files = e.dataTransfer.files;
      document.getElementById('drop-label').textContent = '✔ ' + file.name;
    }
  });
}

async function submitImportFile() {
  const engSel = document.getElementById('import-eng-file');
  if (!engSel || !engSel.value) {
    toast('Select an engagement first — create one under Engagements.', 'error');
    return;
  }
  const file = document.getElementById('import-file').files[0];
  if (!file) { toast('Please select a file', 'error'); return; }

  const fd = new FormData();
  fd.append('file', file);
  fd.append('engagement_id', engSel.value);
  fd.append('tool', document.getElementById('import-tool-file').value);

  const log = document.getElementById('import-log-file');
  log.style.display = 'block';
  log.textContent = `> File: ${file.name}\n> Uploading and parsing...\n`;

  const r = await fetch('/api/import', { method: 'POST', body: fd });
  const data = await r.json();

  if (data.error) {
    log.textContent += `\n✗ Error: ${data.error}`;
    toast(data.error, 'error');
    return;
  }
  log.textContent += `> Tool detected: ${data.tool}\n`;
  if (data.warning) log.textContent += `> ⚠ ${data.warning}\n`;
  if (data.summary && Object.keys(data.summary).length)
    log.textContent += `> Summary: ${JSON.stringify(data.summary, null, 2)}\n`;
  log.textContent += `\n✔ Done! ${data.findings_added} finding(s) imported.`;
  if (data.findings_added > 0) toast(`${data.findings_added} findings imported!`);
  else toast('Parsed OK but no findings were extracted. Try specifying the tool manually.', 'error');
}

async function submitImportPaste() {
  const engSel = document.getElementById('import-eng-paste');
  if (!engSel || !engSel.value) {
    toast('Select an engagement first — create one under Engagements.', 'error');
    return;
  }
  const raw = document.getElementById('import-raw').value.trim();
  if (!raw) { toast('Please paste some content', 'error'); return; }

  const fd = new FormData();
  fd.append('raw_content', raw);
  fd.append('engagement_id', engSel.value);
  fd.append('tool', document.getElementById('import-tool-paste').value);

  const log = document.getElementById('import-log-paste');
  log.style.display = 'block';
  log.textContent = '> Parsing pasted content...\n';

  const r = await fetch('/api/import', { method: 'POST', body: fd });
  const data = await r.json();

  if (data.error) {
    log.textContent += `\n✗ Error: ${data.error}`;
    toast(data.error, 'error');
    return;
  }
  log.textContent += `> Tool: ${data.tool}\n`;
  if (data.warning) log.textContent += `> ⚠ ${data.warning}\n`;
  log.textContent += `\n✔ Done! ${data.findings_added} finding(s) imported.`;
  if (data.findings_added > 0) toast(`${data.findings_added} findings imported!`);
  else toast('No findings extracted. Try selecting the tool manually.', 'error');
}

// ── FINDINGS ─────────────────────────────────────────────────────────────────
async function pageFindings() {
  document.getElementById('topbar-title').textContent = state.currentEngagement ? `Findings — ${state.currentEngagement.title}` : 'Findings';

  const engagements = await api('/engagements');
  state.engagements = engagements;
  const engOptions = engagements.map(e =>
    `<option value="${e.id}" ${state.currentEngagement?.id == e.id ? 'selected' : ''}>${e.title} — ${e.client_name}</option>`
  ).join('');

  document.getElementById('topbar-actions').innerHTML = `
    <select id="findings-eng-sel" style="background:var(--surface-2);border:1px solid var(--border);color:var(--text);padding:8px 12px;border-radius:4px;font-family:var(--sans)" onchange="loadFindings(this.value)">${engOptions}</select>`;

  const eid = state.currentEngagement?.id || engagements[0]?.id;
  document.getElementById('page-content').innerHTML = `<div id="findings-container"><div class="empty"><div class="icon">🔍</div><p>Select an engagement to view findings</p></div></div>`;
  if (eid) loadFindings(eid);
}

function cvssColor(score) {
  if (!score && score !== 0) return 'var(--text-muted)';
  if (score >= 9) return '#7B0000';
  if (score >= 7) return '#C0392B';
  if (score >= 4) return '#E67E22';
  if (score > 0)  return '#27AE60';
  return '#2980B9';
}

function riskGaugeSVG(score, size) {
  size = size || 64;
  if (score === null || score === undefined) return '';
  const color = cvssColor(score);
  const label = score >= 9 ? 'CRITICAL' : score >= 7 ? 'HIGH' : score >= 4 ? 'MEDIUM' : score >= 0.1 ? 'LOW' : 'INFO';
  const r = size * 0.38, cx = size / 2, cy = size * 0.58;
  const stroke = size * 0.10, circ = Math.PI * r;
  const filled = (score / 10) * circ;
  const sx = cx - r, sy = cy, ex = cx + r, ey = cy;
  const fs = size * 0.22, ls = size * 0.10;
  return '<svg width="'+size+'" height="'+Math.round(size*0.65)+'" viewBox="0 0 '+size+' '+Math.round(size*0.65)+'" xmlns="http://www.w3.org/2000/svg">' +
    '<path d="M '+sx+' '+sy+' A '+r+' '+r+' 0 0 1 '+ex+' '+ey+'" fill="none" stroke="#333" stroke-width="'+stroke+'" stroke-linecap="round"/>' +
    '<path d="M '+sx+' '+sy+' A '+r+' '+r+' 0 0 1 '+ex+' '+ey+'" fill="none" stroke="'+color+'" stroke-width="'+stroke+'" stroke-linecap="round"' +
    ' stroke-dasharray="'+filled.toFixed(1)+' '+circ.toFixed(1)+'" stroke-dashoffset="0"/>' +
    '<text x="'+cx+'" y="'+(cy+4)+'" text-anchor="middle" font-size="'+Math.round(fs)+'" font-weight="700" fill="'+color+'" font-family="Space Mono,monospace">'+score.toFixed(1)+'</text>' +
    '<text x="'+cx+'" y="'+(cy+Math.round(size*0.17))+'" text-anchor="middle" font-size="'+Math.round(ls)+'" fill="#888" font-family="Syne,sans-serif">'+label+'</text>' +
    '</svg>';
}

function scoreBreakdownHTML(f) {
  var bd = f.score_breakdown;
  if (typeof bd === 'string') { try { bd = JSON.parse(bd); } catch(e) { bd = null; } }
  if (!bd || typeof bd !== 'object') return '';
  var items = [
    {key:'cvss_base',       label:'CVSS Base',       icon:'🔬'},
    {key:'exploitability',  label:'Exploitability',  icon:'⚡'},
    {key:'business_impact', label:'Business Impact', icon:'💼'},
    {key:'exposure',        label:'Exposure',        icon:'🌐'},
  ];
  var rows = items.map(function(it) {
    var d = bd[it.key] || {};
    var sc = (d.score || 0).toFixed(1);
    var wt = Math.round((d.weight || 0) * 100);
    var col = cvssColor(d.score || 0);
    var barW = Math.round((d.score || 0) / 10 * 100);
    return '<div style="margin-bottom:12px">' +
      '<div style="display:flex;justify-content:space-between;align-items:baseline;margin-bottom:4px">' +
      '<span style="font-size:12px;font-weight:600">'+it.icon+' '+it.label+'</span>' +
      '<span style="font-family:var(--mono);font-weight:700;color:'+col+';font-size:13px">'+sc+
      '<span style="font-size:10px;color:var(--text-muted);font-weight:400"> / 10 · '+wt+'% weight</span></span></div>' +
      '<div style="background:var(--surface-3);border-radius:3px;height:5px;margin-bottom:5px">' +
      '<div style="width:'+barW+'%;height:5px;background:'+col+';border-radius:3px;transition:width 0.4s"></div></div>' +
      '<div style="font-size:11px;color:var(--text-muted);line-height:1.5">'+(d.rationale||'')+'</div></div>';
  }).join('');

  var isOverridden = (f.score_override !== null && f.score_override !== undefined);
  var resetBtn = isOverridden ? '<button class="btn btn-outline btn-sm" onclick="resetScoreOverride('+f.id+')">Reset to Auto</button>' : '';
  return '<div style="background:var(--surface-3);border:1px solid var(--border);border-radius:6px;padding:16px;margin-bottom:14px">' +
    '<div style="display:flex;align-items:flex-start;gap:16px;margin-bottom:14px">' +
    '<div>'+riskGaugeSVG(f.risk_score !== null && f.risk_score !== undefined ? f.risk_score : (f.cvss_score || 0), 72)+'</div>' +
    '<div style="flex:1"><div style="font-size:11px;letter-spacing:2px;text-transform:uppercase;color:var(--text-muted);margin-bottom:6px">' +
    'Risk Score ' + (isOverridden ? '<span style="color:var(--orange);margin-left:6px">· Manually Overridden</span>' : '· Auto-Computed') +
    '</div>'+rows+'</div></div>' +
    '<div style="border-top:1px solid var(--border);padding-top:12px">' +
    '<div style="font-size:11px;letter-spacing:1px;text-transform:uppercase;color:var(--text-muted);margin-bottom:8px">'+(isOverridden?'✎ Override Active':'✎ Override Score')+'</div>' +
    '<div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">' +
    '<input id="override-score-'+f.id+'" type="number" min="0" max="10" step="0.1"' +
    ' value="'+(isOverridden ? f.score_override : '')+'"' +
    ' placeholder="0.0 – 10.0" style="width:100px;font-family:var(--mono);padding:6px 10px;font-size:13px">' +
    '<input id="override-note-'+f.id+'" type="text"' +
    ' value="'+(f.score_override_note||'')+'"' +
    ' placeholder="Reason (e.g. mitigating control in place)" style="flex:1;min-width:160px;padding:6px 10px;font-size:13px">' +
    '<button class="btn btn-primary btn-sm" onclick="submitScoreOverride('+f.id+')">Save Override</button>' +
    resetBtn + '</div></div></div>';
}

async function loadFindings(eid, filters) {
  filters = filters || {};
  state._currentEid = eid;
  const [findings, engagement] = await Promise.all([
    api('/findings/'+eid+'/cvss'),
    api('/engagements/'+eid)
  ]);
  state.currentEngagement = engagement;
  const stats = engagement.stats || {};

  let filtered = findings;
  if (filters.q)        filtered = filtered.filter(f => (f.title||'').toLowerCase().includes(filters.q)||(f.description||'').toLowerCase().includes(filters.q)||(f.affected_host||'').toLowerCase().includes(filters.q));
  if (filters.severity) filtered = filtered.filter(f => f.severity === filters.severity);
  if (filters.tool)     filtered = filtered.filter(f => f.tool === filters.tool);
  if (filters.status)   filtered = filtered.filter(f => (f.status||'Open') === filters.status);

  const tools = [...new Set(findings.map(f => f.tool).filter(Boolean))];
  const scColors = {Critical:'#7B0000',High:'#C0392B',Medium:'#E67E22',Low:'#27AE60'};

  const rows = filtered.map(function(f) {
    const rs = (f.risk_score !== null && f.risk_score !== undefined) ? f.risk_score : (f.cvss_score || null);
    const rsCol = cvssColor(rs);
    const rsLabel = rs !== null ? rs.toFixed(1) : '—';
    const isOverridden = f.score_override !== null && f.score_override !== undefined;
    const statuses = ['Open','Closed','Accepted','In Progress'].map(s=>`<option ${(f.status||'Open')===s?'selected':''}>${s}</option>`).join('');
    const sevOpts  = ['Critical','High','Medium','Low','Info'].map(s=>`<option ${f.severity===s?'selected':''}>${s}</option>`).join('');
    return `<tr class="finding-row" onclick="toggleFinding(${f.id})">
      <td><input type="checkbox" class="find-check" value="${f.id}" onclick="event.stopPropagation()" style="width:auto"></td>
      <td style="font-family:var(--mono);font-size:11px;color:var(--text-muted)">F-${String(f.id).padStart(3,'0')}</td>
      <td>${sevBadge(f.severity)}</td>
      <td style="font-weight:600">${f.title}</td>
      <td><span class="badge badge-tool">${f.tool}</span></td>
      <td style="text-align:center">
        <div style="display:inline-flex;flex-direction:column;align-items:center;gap:1px">
          <span style="font-family:var(--mono);font-size:14px;font-weight:800;color:${rsCol};line-height:1">${rsLabel}</span>
          <span style="font-size:9px;letter-spacing:1px;color:${rsCol};text-transform:uppercase;line-height:1">${f.risk_label||''}</span>
          ${isOverridden ? '<span style="font-size:8px;color:var(--orange)">overridden</span>' : ''}
        </div>
      </td>
      <td style="font-size:12px;color:var(--text-muted)">${(f.affected_host||f.affected_url||'—').slice(0,28)}</td>
      <td><span class="badge badge-tool">${f.status||'Open'}</span></td>
    </tr>
    <tr><td colspan="8" style="padding:0"><div class="finding-detail" id="fd-${f.id}">
      ${scoreBreakdownHTML(f)}
      <div class="finding-edit-grid">
        <div class="form-group"><label>Severity</label><select onchange="qUpdate(${f.id},'severity',this.value)">${sevOpts}</select></div>
        <div class="form-group"><label>Status</label><select onchange="qUpdate(${f.id},'status',this.value)">${statuses}</select></div>
      </div>
      <div class="form-group"><label>Description</label>
        <p style="color:var(--text-muted);font-size:14px;line-height:1.7;white-space:pre-wrap">${f.description||'—'}</p>
      </div>
      <div class="form-group"><label>Recommendation</label>
        <textarea onblur="qUpdate(${f.id},'recommendation',this.value)" style="min-height:80px">${f.recommendation||''}</textarea>
      </div>
      <div class="form-group"><label>Pentester Notes / Evidence</label>
        <textarea onblur="qUpdate(${f.id},'retest_notes',this.value)" style="min-height:60px" placeholder="PoC steps, screenshot paths, HTTP requests...">${f.retest_notes||''}</textarea>
      </div>
      <div style="display:flex;gap:10px;margin-top:12px">
        <button class="btn btn-danger btn-sm" onclick="deleteFinding(${f.id})">Delete</button>
      </div>
    </div></td></tr>`;
  }).join('');

  const sevBars = ['Critical','High','Medium','Low'].map(s => `
    <div style="background:var(--surface);border:1px solid var(--border);border-top:3px solid ${scColors[s]};border-radius:6px;padding:10px 16px;min-width:80px;cursor:pointer"
         onclick="applyFilter('severity','${s}')">
      <div style="font-size:10px;letter-spacing:2px;text-transform:uppercase;color:var(--text-muted)">${s}</div>
      <div style="font-size:24px;font-weight:800;font-family:var(--mono)">${stats.by_severity?.[s]||0}</div>
    </div>`).join('');

  const toolOpts  = tools.map(t=>`<option value="${t}">${t}</option>`).join('');
  const sevOpts2  = ['Critical','High','Medium','Low','Info'].map(s=>`<option value="${s}">${s}</option>`).join('');
  const statOpts2 = ['Open','Closed','Accepted','In Progress'].map(s=>`<option value="${s}">${s}</option>`).join('');

  document.getElementById('findings-container').innerHTML = `
    <div style="display:flex;gap:10px;margin-bottom:16px;flex-wrap:wrap;align-items:center">
      ${sevBars}
      <div style="background:var(--surface);border:1px solid var(--border);border-radius:6px;padding:10px 16px;min-width:80px">
        <div style="font-size:10px;letter-spacing:2px;text-transform:uppercase;color:var(--text-muted)">Total</div>
        <div style="font-size:24px;font-weight:800;font-family:var(--mono);color:var(--accent)">${stats.total_findings||0}</div>
      </div>
      <div style="margin-left:auto;display:flex;gap:8px;flex-wrap:wrap">
        <button class="btn btn-primary btn-sm" title="Compute risk scores for all findings" onclick="scoreAllFindings(${eid})">⚡ Score All</button>
        <button class="btn btn-outline btn-sm" onclick="showManualFindingForm(${eid})">+ Add Finding</button>
        <button class="btn btn-outline btn-sm" onclick="runDedup(${eid})">Dedup</button>
        <button class="btn btn-outline btn-sm" onclick="exportFindings(${eid},'csv')">CSV</button>
        <button class="btn btn-outline btn-sm" onclick="exportFindings(${eid},'json')">JSON</button>
        <button class="btn btn-outline btn-sm" onclick="exportFindings(${eid},'markdown')">MD</button>
      </div>
    </div>

    <div id="bulk-bar" style="display:none;background:var(--surface-2);border:1px solid var(--accent);border-radius:6px;padding:10px 16px;margin-bottom:12px;gap:12px;align-items:center">
      <span id="bulk-count" style="font-size:13px;color:var(--accent)">0 selected</span>
      <button class="btn btn-outline btn-sm" onclick="bulkStatus('Closed')">Mark Closed</button>
      <button class="btn btn-outline btn-sm" onclick="bulkStatus('Accepted')">Mark Accepted</button>
      <button class="btn btn-danger btn-sm" onclick="bulkDelete()">Delete Selected</button>
      <button class="btn btn-outline btn-sm" style="margin-left:auto" onclick="clearSelection()">✕ Clear</button>
    </div>

    <div class="search-bar" style="margin-bottom:14px">
      <input id="srch-q" placeholder="Search title, description, host…" oninput="debounceSearch(${eid})" style="flex:1">
      <select id="srch-sev" onchange="applySearchFilter(${eid})"><option value="">All Severities</option>${sevOpts2}</select>
      <select id="srch-tool" onchange="applySearchFilter(${eid})"><option value="">All Tools</option>${toolOpts}</select>
      <select id="srch-status" onchange="applySearchFilter(${eid})"><option value="">All Statuses</option>${statOpts2}</select>
      <button class="btn btn-outline btn-sm" onclick="clearSearch(${eid})">✕</button>
    </div>

    <div id="manual-form-container"></div>

    <div class="card"><div class="table-wrap"><table>
      <tr>
        <th style="width:30px"><input type="checkbox" id="check-all" onclick="toggleAll(this)" style="width:auto"></th>
        <th>ID</th><th>Severity</th><th>Finding</th><th>Tool</th>
        <th style="text-align:center">Risk Score ↕</th><th>Target</th><th>Status</th>
      </tr>
      ${rows || '<tr><td colspan="8" style="text-align:center;color:var(--text-muted);padding:40px">No findings. Click "⚡ Score All" after importing scans.</td></tr>'}
    </table></div>
    ${filtered.length ? '<div style="padding:10px 16px;border-top:1px solid var(--border);font-size:12px;color:var(--text-muted)">Showing '+filtered.length+' of '+findings.length+' findings · Click any row to expand score breakdown</div>' : ''}
    </div>`;

  document.querySelectorAll('.find-check').forEach(cb => {
    cb.addEventListener('change', updateBulkBar);
  });
}

async function submitScoreOverride(fid) {
  const scoreEl = document.getElementById('override-score-'+fid);
  const noteEl  = document.getElementById('override-note-'+fid);
  const score   = parseFloat(scoreEl ? scoreEl.value : '');
  if (isNaN(score) || score < 0 || score > 10) {
    toast('Enter a score between 0.0 and 10.0', 'error'); return;
  }
  const r = await fetch('/api/findings/'+fid+'/score/override', {
    method: 'PUT', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({ score: score, note: noteEl ? noteEl.value : '' })
  });
  const d = await r.json();
  if (d.ok) { toast('Score set to '+score.toFixed(1)+' ('+d.label+')'); loadFindings(state._currentEid); }
  else toast(d.error || 'Failed', 'error');
}

async function resetScoreOverride(fid) {
  const r = await fetch('/api/findings/'+fid+'/score/reset', { method: 'DELETE' });
  const d = await r.json();
  if (d.ok) { toast('Score reset to '+d.risk_score+' (auto)'); loadFindings(state._currentEid); }
  else toast(d.error || 'Failed', 'error');
}

async function scoreAllFindings(eid) {
  const btn = event && event.currentTarget;
  if (btn) { btn.disabled = true; btn.textContent = '⏳ Scoring…'; }
  const r = await fetch('/api/findings/'+eid+'/score-all', { method: 'POST' });
  const d = await r.json();
  if (btn) { btn.disabled = false; btn.textContent = '⚡ Score All'; }
  if (d.ok) { toast('Scored '+d.scored+' of '+d.total+' findings'); loadFindings(eid); }
  else toast(d.error || 'Failed', 'error');
}

function toggleFinding(id) {
  const el = document.getElementById(`fd-${id}`);
  if (!el) return;
  el.classList.toggle('show');
}

async function qUpdate(id, field, value) {
  await put(`/findings/${id}`, { [field]: value });
  toast('Saved');
}

async function deleteFinding(id) {
  if (!confirm('Delete this finding?')) return;
  await del(`/findings/${id}`);
  toast('Deleted');
  loadFindings(state.currentEngagement?.id);
}

// ── REPORTS ───────────────────────────────────────────────────────────────────
async function pageReports() {
  document.getElementById('topbar-title').textContent = 'Generate Report';
  document.getElementById('topbar-actions').innerHTML = '';
  const [engagements, reports, pdfCheck] = await Promise.all([
    api('/engagements'), api('/reports'), api('/pdf-available')
  ]);
  state.engagements = engagements;
  const pdfAvailable = pdfCheck?.available || false;

  const engOptions = engagements.map(e => `<option value="${e.id}">${e.title} — ${e.client_name}</option>`).join('');

  document.getElementById('page-content').innerHTML = `
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:24px">
      <div class="card">
        <div class="card-header"><span class="card-title">New Report</span></div>
        <div class="card-body">
          <div class="form-group"><label>Engagement *</label><select id="rep-eng">${engOptions}</select></div>
          <div class="form-group">
            <label>Template</label>
            <select id="rep-tmpl">
              <option value="professional">Professional — Full technical report with cover page</option>
              <option value="executive">Executive — Management-level KPI dashboard</option>
              <option value="remediation">Remediation — Developer-facing fix guide with CVSS &amp; steps</option>
            </select>
            <div id="tmpl-desc" style="margin-top:8px;font-size:12px;color:var(--text-muted)">
              Formal pentest report with cover page, TOC, findings, and methodology sections.
            </div>
          </div>
          <div class="form-group"><label>Consulting Company</label><input id="rep-company" placeholder="SecureOps Ltd"></div>
          <div class="form-group"><label>Lead Pentester</label><input id="rep-lead" placeholder="Your name"></div>
          <div class="form-group"><label>Team Members (comma-separated)</label><input id="rep-team" placeholder="Alice, Bob, Charlie"></div>
          <div class="form-group"><label>Executive Summary</label>
            <textarea id="rep-exec" style="min-height:100px" placeholder="High-level summary of the assessment, risk posture, and key recommendations..."></textarea>
          </div>
          <div class="form-group"><label>Methodology (optional — auto-filled if blank)</label>
            <textarea id="rep-method" style="min-height:60px" placeholder="Testing methodology, standards followed, tools used..."></textarea>
          </div>
          <div style="display:flex;gap:16px;margin-bottom:20px;flex-wrap:wrap">
            <label style="display:flex;align-items:center;gap:8px;font-size:14px;text-transform:none;letter-spacing:0;cursor:pointer">
              <input type="checkbox" id="rep-dedup" checked style="width:auto">
              Auto-deduplicate findings
            </label>
            <label style="display:flex;align-items:center;gap:8px;font-size:14px;text-transform:none;letter-spacing:0;cursor:pointer;${pdfAvailable?'':'opacity:0.4'}">
              <input type="checkbox" id="rep-pdf" ${pdfAvailable?'':'disabled'} style="width:auto">
              Also export PDF ${pdfAvailable?'':'(install weasyprint)'}
            </label>
          </div>
          <button class="btn btn-primary" onclick="generateReport()">⚡ Generate Report</button>
          <div id="rep-status" style="margin-top:14px;font-size:14px;line-height:1.8"></div>
        </div>
      </div>

      <div class="card">
        <div class="card-header"><span class="card-title">Previous Reports</span></div>
        <div style="padding:0">
          <table>
            <tr><th>Eng#</th><th>Template</th><th>Generated</th><th>Actions</th></tr>
            ${reports.length ? reports.map(r => {
              const fn = r.output_path.split('/').pop();
              const pdfFn = fn.replace('.html','.pdf');
              return `<tr>
                <td style="font-family:var(--mono)">#${r.engagement_id}</td>
                <td><span class="badge badge-tool">${r.template}</span></td>
                <td style="font-size:12px">${r.generated_at?.slice(0,16)}</td>
                <td>
                  <div style="display:flex;gap:6px;flex-wrap:wrap">
                    <a href="/api/report/view/${fn}" target="_blank" class="btn btn-outline btn-sm">View</a>
                    <a href="/api/report/download/${fn}" class="btn btn-primary btn-sm">HTML</a>
                    <button class="btn btn-outline btn-sm" onclick="exportPDF('${fn}')">PDF</button>
                  </div>
                </td>
              </tr>`;
            }).join('') : '<tr><td colspan="4" style="text-align:center;color:var(--text-muted);padding:30px">No reports yet</td></tr>'}
          </table>
        </div>
      </div>
    </div>`;

  // Template description hints
  document.getElementById('rep-tmpl').addEventListener('change', function() {
    const hints = {
      professional: 'Formal pentest report with cover page, TOC, findings, and methodology sections.',
      executive: 'Management-facing report: risk KPIs, severity counts, and a concise findings table.',
      remediation: 'Developer-facing guide: CVSS scores, step-by-step fix instructions, retest checklist, and auto-generated recommendations.',
    };
    document.getElementById('tmpl-desc').textContent = hints[this.value] || '';
  });
}

async function generateReport() {
  const eid = document.getElementById('rep-eng').value;
  const team = document.getElementById('rep-team').value.split(',').map(s=>s.trim()).filter(Boolean);
  const status = document.getElementById('rep-status');
  const dedup = document.getElementById('rep-dedup').checked;
  const exportPdf = document.getElementById('rep-pdf')?.checked || false;
  status.innerHTML = '<span class="spinner"></span> Generating report...';

  const r = await post('/report/generate', {
    engagement_id: parseInt(eid),
    template: document.getElementById('rep-tmpl').value,
    company: document.getElementById('rep-company').value,
    lead_pentester: document.getElementById('rep-lead').value,
    team,
    executive_summary: document.getElementById('rep-exec').value,
    methodology: document.getElementById('rep-method').value,
    deduplicate: dedup,
    export_pdf: exportPdf,
  });

  if (r.ok) {
    const pdfLine = r.pdf_filename
      ? ` &nbsp;|&nbsp; <a href="/api/report/download/${r.pdf_filename}" style="color:var(--orange)">📄 PDF</a>`
      : '';
    status.innerHTML = `✔ Done — ${r.findings_count} findings.<br>
      <a href="/api/report/view/${r.filename}" target="_blank" style="color:var(--accent)">🔗 View HTML</a>
      &nbsp;|&nbsp; <a href="/api/report/download/${r.filename}" style="color:var(--accent)">⬇ Download HTML</a>
      ${pdfLine}`;
    toast('Report generated!');
  } else {
    status.textContent = '✗ ' + (r.error || 'Unknown error');
    toast('Error generating report', 'error');
  }
}

async function exportPDF(filename) {
  const r = await api(`/report/export-pdf/${filename}`);
  if (r.ok) {
    toast('PDF ready!');
    const a = document.createElement('a');
    a.href = `/api/report/download/${r.pdf_filename}`;
    a.click();
  } else {
    toast(r.error || 'PDF export failed', 'error');
  }
}


// ── RETEST ────────────────────────────────────────────────────────────────────
async function pageRetest() {
  document.getElementById('topbar-title').textContent = 'Retest Tracker';
  document.getElementById('topbar-actions').innerHTML = '';
  const clients = await api('/clients');

  const clientButtons = clients.map(c =>
    `<button class="btn btn-outline btn-sm" onclick="loadRetest(${c.id},'${c.name}')">${c.name}</button>`
  ).join(' ');

  document.getElementById('page-content').innerHTML = `
    <div class="card" style="margin-bottom:20px">
      <div class="card-header"><span class="card-title">Select Client for Retest</span></div>
      <div class="card-body" style="display:flex;gap:10px;flex-wrap:wrap">${clientButtons || '<p style="color:var(--text-muted)">No clients yet</p>'}</div>
    </div>
    <div id="retest-content"></div>`;
}

async function loadRetest(clientId, clientName) {
  const findings = await api(`/retest/${clientId}`);
  const container = document.getElementById('retest-content');

  if (!findings.length) {
    container.innerHTML = `<div class="empty"><div class="icon">✅</div><p>No open findings for ${clientName}</p></div>`;
    return;
  }

  container.innerHTML = `
    <div class="card">
      <div class="card-header"><span class="card-title">Open Findings — ${clientName}</span><span style="color:var(--text-muted);font-size:14px">${findings.length} finding(s)</span></div>
      <div class="card-body">
        ${findings.map(f => `
        <div class="retest-item">
          <div style="display:flex;justify-content:space-between;align-items:flex-start;margin-bottom:12px">
            <div>
              ${sevBadge(f.severity)}
              <span style="font-weight:600;margin-left:10px">${f.title}</span>
              <div style="color:var(--text-muted);font-size:12px;margin-top:4px">
                ${f.engagement_title} &bull; ${f.start_date} &bull; <span class="badge badge-tool">${f.tool}</span>
              </div>
            </div>
            <div style="display:flex;gap:8px;align-items:center">
              <select id="rs-${f.id}" style="background:var(--surface-3);border:1px solid var(--border);color:var(--text);padding:6px 10px;border-radius:4px">
                <option>Not Tested</option><option>Fixed</option><option>Not Fixed</option><option>Partial</option>
              </select>
              <button class="btn btn-primary btn-sm" onclick="submitRetest(${f.id})">Update</button>
            </div>
          </div>
          <div class="form-group" style="margin:0">
            <textarea id="rn-${f.id}" style="min-height:60px;font-size:13px" placeholder="Retest notes..."></textarea>
          </div>
        </div>`).join('')}
      </div>
    </div>`;
}

async function submitRetest(fid) {
  const status = document.getElementById(`rs-${fid}`).value;
  const notes = document.getElementById(`rn-${fid}`).value;
  await fetch(`/api/retest/${fid}`, {
    method: 'PUT', headers: {'Content-Type':'application/json'},
    body: JSON.stringify({ retest_status: status, retest_notes: notes })
  });
  toast('Retest status updated!');
}

// ── SESSION PT PAGE ───────────────────────────────────────────────────────────
async function pageSessionPT() {
  document.getElementById('topbar-title').textContent = 'Session Management PT';
  document.getElementById('topbar-actions').innerHTML = '';

  const [engagements, checks] = await Promise.all([
    api('/engagements'),
    api('/session-pt/checks'),
  ]);
  state.engagements = engagements;

  const noEngs = !engagements.length;
  const engOptions = engagements.map(e =>
    `<option value="${e.id}">${e.title} — ${e.client_name}</option>`
  ).join('');

  const checksHtml = checks.map(c => `
    <div style="padding:10px 18px;border-bottom:1px solid var(--border);display:flex;gap:10px;align-items:flex-start">
      <code style="font-family:var(--mono);font-size:10px;color:var(--accent);background:var(--accent-dim);padding:2px 6px;border-radius:3px;white-space:nowrap;margin-top:2px">${c.id}</code>
      <div>
        <div style="font-size:13px;font-weight:600;margin-bottom:2px">${c.name}</div>
        <div style="font-size:11px;color:var(--text-muted)">${c.desc}</div>
      </div>
    </div>`).join('');

  document.getElementById('page-content').innerHTML = `
    <div style="display:grid;grid-template-columns:1fr 300px;gap:24px;align-items:start">
      <div>
        <div class="tabs" style="margin-bottom:0">
          <div class="tab active" onclick="sptTab(this,'spt-unauth')">🌐 Unauthenticated Scan</div>
          <div class="tab" onclick="sptTab(this,'spt-auth')">🔑 Authenticated Scan</div>
          <div class="tab" onclick="sptTab(this,'spt-history');loadSPTHistory()">📋 Scan History</div>
        </div>

        ${noEngs ? `<div style="background:rgba(255,145,0,0.1);border:1px solid var(--orange);padding:14px 18px;font-size:14px;color:var(--orange)">
          ⚠ No engagements. <a href="#" onclick="showPage('engagements');modalNewEngagement()" style="color:var(--accent)">Create one first →</a>
        </div>` : ''}

        <div id="spt-unauth" class="tab-pane card" style="border-radius:0 0 6px 6px;border-top:none">
          <div class="card-body">
            <p style="color:var(--text-muted);font-size:13px;margin-bottom:20px;line-height:1.7">
              No login required. Runs <strong style="color:var(--text)">${checks.length} automated checks</strong>
              as an anonymous user — cookies, JWT, CSRF, TLS, CSP, clickjacking, mixed content, and more.
            </p>
            <div class="form-row">
              <div class="form-group">
                <label>Target URL or IP *</label>
                <input id="spt-target" placeholder="https://app.example.com or 192.168.1.50"
                       style="font-family:var(--mono)"
                       onkeydown="if(event.key==='Enter')startSessionScan()">
              </div>
              <div class="form-group">
                <label>Engagement *</label>
                <select id="spt-eng">${engOptions||'<option value="">— none —</option>'}</select>
              </div>
            </div>
            <div class="form-group" style="max-width:200px">
              <label>Timeout</label>
              <select id="spt-timeout">
                <option value="8">8s — fast</option>
                <option value="15" selected>15s — recommended</option>
                <option value="30">30s — slow targets</option>
              </select>
            </div>
            <button class="btn btn-primary" id="spt-btn" onclick="startSessionScan()" ${noEngs?'disabled':''}>▶ Start Scan</button>
          </div>
        </div>

        <div id="spt-auth" class="tab-pane card" style="display:none;border-radius:0 0 6px 6px;border-top:none">
          <div class="card-body">
            <p style="color:var(--text-muted);font-size:13px;margin-bottom:20px;line-height:1.7">
              Supply a valid session cookie to probe authenticated pages. Re-runs all checks as a logged-in user,
              catching issues invisible to unauthenticated scans.
            </p>
            <div class="form-row">
              <div class="form-group"><label>Target URL *</label>
                <input id="spt-auth-target" placeholder="https://app.example.com" style="font-family:var(--mono)">
              </div>
              <div class="form-group"><label>Engagement *</label>
                <select id="spt-auth-eng">${engOptions||'<option value="">— none —</option>'}</select>
              </div>
            </div>
            <div class="form-row">
              <div class="form-group"><label>Cookie Name</label>
                <input id="spt-cookie-name" placeholder="session_id / PHPSESSID" style="font-family:var(--mono)">
              </div>
              <div class="form-group"><label>Cookie Value</label>
                <input id="spt-cookie-value" type="password" placeholder="paste value here" style="font-family:var(--mono)">
              </div>
            </div>
            <div style="background:var(--surface-2);border:1px solid var(--border);border-radius:6px;padding:10px 14px;font-size:12px;color:var(--text-muted);margin-bottom:16px">
              DevTools → Application → Cookies → copy the session cookie name and value.
            </div>
            <button class="btn btn-primary" id="spt-auth-btn" onclick="startAuthScan()" ${noEngs?'disabled':''}>🔑 Start Authenticated Scan</button>
          </div>
        </div>

        <div id="spt-history" class="tab-pane card" style="display:none;border-radius:0 0 6px 6px;border-top:none">
          <div id="spt-history-content">
            <div style="padding:20px">
              <div class="form-group" style="max-width:360px">
                <label>Engagement</label>
                <select id="spt-hist-eng" onchange="loadSPTHistory()">${engOptions}</select>
              </div>
              <p style="color:var(--text-muted);font-size:13px">Select an engagement to view session PT history.</p>
            </div>
          </div>
        </div>

        <div id="spt-progress-card" style="display:none;margin-top:16px" class="card">
          <div class="card-header"><span id="spt-step" style="font-size:14px;font-weight:600">Initialising…</span></div>
          <div class="card-body">
            <div style="background:var(--surface-3);border-radius:4px;height:6px;margin-bottom:12px;overflow:hidden">
              <div id="spt-bar" style="height:6px;background:var(--accent);width:0%;transition:width 0.5s;border-radius:4px"></div>
            </div>
            <div id="spt-log" class="terminal" style="display:block;min-height:60px;max-height:200px;overflow-y:auto;font-size:12px"></div>
          </div>
        </div>
        <div id="spt-results" style="margin-top:16px"></div>
      </div>

      <div class="card" style="position:sticky;top:80px;max-height:calc(100vh - 100px);overflow-y:auto">
        <div class="card-header"><span class="card-title">Checks (${checks.length})</span></div>
        ${checksHtml}
        <div style="padding:12px 18px;font-size:11px;color:var(--text-muted);border-top:1px solid var(--border)">OWASP WSTG-SESS-01 – WSTG-SESS-10</div>
      </div>
    </div>`;
}

function sptTab(el, tabId) {
  document.querySelectorAll('#page-content .tab').forEach(t => t.classList.remove('active'));
  document.querySelectorAll('.tab-pane').forEach(p => p.style.display = 'none');
  el.classList.add('active');
  const pane = document.getElementById(tabId);
  if (pane) pane.style.display = 'block';
}

let _sptPollTimer = null;

async function startSessionScan() {
  const target  = document.getElementById('spt-target')?.value.trim();
  const eid     = document.getElementById('spt-eng')?.value;
  const timeout = document.getElementById('spt-timeout')?.value || '15';
  if (!target) { toast('Enter a target URL or IP', 'error'); return; }
  if (!eid)    { toast('Select an engagement', 'error'); return; }
  _launchSPT('/session-pt/scan', {target, engagement_id: eid, timeout: parseInt(timeout)}, 'spt-btn', '▶ Start Scan');
}

async function startAuthScan() {
  const target = document.getElementById('spt-auth-target')?.value.trim();
  const eid    = document.getElementById('spt-auth-eng')?.value;
  const cname  = document.getElementById('spt-cookie-name')?.value.trim();
  const cval   = document.getElementById('spt-cookie-value')?.value.trim();
  if (!target) { toast('Enter target URL', 'error'); return; }
  if (!eid)    { toast('Select engagement', 'error'); return; }
  if (!cname)  { toast('Enter cookie name', 'error'); return; }
  if (!cval)   { toast('Enter cookie value', 'error'); return; }
  _launchSPT('/session-pt/authenticated-scan',
    {target, engagement_id: eid, cookie_name: cname, cookie_value: cval},
    'spt-auth-btn', '🔑 Start Authenticated Scan');
}

async function _launchSPT(endpoint, payload, btnId, btnLabel) {
  const btn = document.getElementById(btnId);
  if (btn) { btn.disabled = true; btn.textContent = '⏳ Scanning…'; }
  document.getElementById('spt-progress-card').style.display = 'block';
  document.getElementById('spt-results').innerHTML = '';
  const log = document.getElementById('spt-log');
  log.textContent = `> Target: ${payload.target}\n> Launching…\n`;

  const r = await post(endpoint, payload);
  if (r.error) {
    toast(r.error, 'error');
    if (btn) { btn.disabled = false; btn.textContent = btnLabel; }
    return;
  }
  log.textContent += `> Job: ${r.job_id}\n`;
  if (_sptPollTimer) clearInterval(_sptPollTimer);
  _sptPollTimer = setInterval(async () => {
    const job = await api(`/session-pt/status/${r.job_id}`);
    document.getElementById('spt-bar').style.width = job.progress + '%';
    document.getElementById('spt-step').textContent = job.step || 'Running…';
    const last = log.textContent.split('\n').filter(Boolean).pop() || '';
    if (job.step && !last.includes(job.step)) { log.textContent += `> ${job.step}\n`; log.scrollTop = log.scrollHeight; }

    if (job.status === 'done') {
      clearInterval(_sptPollTimer);
      log.textContent += `\n✔ Complete — ${job.result.findings} findings imported.\n`;
      (job.result.errors||[]).forEach(e => { log.textContent += `  ⚠ ${e}\n`; });
      _renderSPTResults(job.result, job.target || payload.target, parseInt(payload.engagement_id));
      if (btn) { btn.disabled = false; btn.textContent = btnLabel; }
      toast(`Session PT done — ${job.result.findings} findings!`);
    } else if (job.status === 'error') {
      clearInterval(_sptPollTimer);
      log.textContent += `\n✗ ${job.error}\n`;
      toast('Error: ' + job.error, 'error');
      if (btn) { btn.disabled = false; btn.textContent = btnLabel; }
    }
  }, 900);
}

function _renderSPTResults(result, target, eid) {
  const c   = document.getElementById('spt-results');
  const sum = result.summary || {};
  const sc  = {Critical:'#7B0000',High:'#C0392B',Medium:'#E67E22',Low:'#27AE60',Info:'#2980B9'};
  const inf = result.info || {};
  const sevCards = ['Critical','High','Medium','Low','Info'].map(s => {
    const n = sum.by_severity?.[s] || 0; if (!n) return '';
    return `<div style="background:var(--surface);border:1px solid var(--border);border-top:3px solid ${sc[s]};border-radius:6px;padding:10px 14px;text-align:center;min-width:70px">
      <div style="font-size:9px;letter-spacing:2px;text-transform:uppercase;color:var(--text-muted)">${s}</div>
      <div style="font-size:22px;font-weight:800;font-family:var(--mono);color:${sc[s]}">${n}</div></div>`;
  }).join('');
  const infItems = Object.entries(inf).filter(([,v])=>v)
    .map(([k,v])=>`<span style="font-size:12px;color:var(--text-muted)">${k}: <strong style="color:var(--text)">${v}</strong></span>`).join(' · ');
  c.innerHTML = `<div class="card">
    <div class="card-header">
      <div><div class="card-title">Results — ${target}</div>${infItems?`<div style="margin-top:4px">${infItems}</div>`:''}</div>
      <button class="btn btn-primary btn-sm" onclick="openEngagement(${eid})">View &amp; Report →</button>
    </div>
    <div class="card-body">
      <div style="display:flex;gap:10px;flex-wrap:wrap;margin-bottom:14px">${sevCards||'<span style="color:var(--text-muted)">No findings</span>'}</div>
      <p style="font-size:13px;color:var(--text-muted)">
        Findings saved to engagement #${eid}.
        <a href="#" onclick="openEngagement(${eid})" style="color:var(--accent)">View &amp; Report →</a>
      </p>
    </div>
  </div>`;
}

async function loadSPTHistory() {
  const sel = document.getElementById('spt-hist-eng');
  if (!sel || !sel.value) return;
  const eid = sel.value;
  const scans = await api(`/session-pt/history/${eid}`);
  const cont = document.getElementById('spt-history-content');
  const engOpts = state.engagements.map(e=>`<option value="${e.id}" ${e.id==eid?'selected':''}>${e.title}</option>`).join('');

  if (!scans.length) {
    cont.innerHTML = `<div style="padding:20px">
      <div class="form-group" style="max-width:360px;margin-bottom:12px">
        <label>Engagement</label><select id="spt-hist-eng" onchange="loadSPTHistory()">${engOpts}</select>
      </div>
      <p style="color:var(--text-muted);font-size:13px">No session PT scans yet for this engagement.</p></div>`;
    return;
  }
  const rows = scans.map(s=>`<tr>
    <td style="font-family:var(--mono);font-size:12px;color:var(--text-muted)">#${s.id}</td>
    <td>${s.target||'—'}</td>
    <td style="font-size:13px">${s.imported_at?.slice(0,16)||'—'}</td>
    <td style="font-family:var(--mono)">${s.findings}</td></tr>`).join('');
  cont.innerHTML = `<div style="padding:14px 18px;border-bottom:1px solid var(--border)">
    <div class="form-group" style="max-width:360px;margin:0">
      <label>Engagement</label><select id="spt-hist-eng" onchange="loadSPTHistory()">${engOpts}</select>
    </div></div>
    <table><tr><th>ID</th><th>Target</th><th>Date</th><th>Findings</th></tr>${rows}</table>`;
}



// ── SCAN LAUNCHER PAGE ───────────────────────────────────────────────────────
async function pageLauncher() {
  document.getElementById('topbar-title').textContent = 'Scan Launcher';
  document.getElementById('topbar-actions').innerHTML = '';

  const [engagements, tools] = await Promise.all([
    api('/engagements'),
    api('/launcher/tools'),
  ]);
  state.engagements = engagements;

  if (!engagements.length) {
    document.getElementById('page-content').innerHTML = `
      <div style="max-width:520px;margin:60px auto;text-align:center">
        <div style="font-size:48px;margin-bottom:20px">🚀</div>
        <h2 style="font-weight:700;margin-bottom:12px">No Engagement Found</h2>
        <p style="color:var(--text-muted);margin-bottom:24px">Create an engagement first to save scan findings.</p>
        <button class="btn btn-primary" onclick="showPage('engagements');modalNewEngagement()">+ Create Engagement</button>
      </div>`;
    return;
  }

  const engOptions = engagements.map(e =>
    `<option value="${e.id}">${e.title} — ${e.client_name}</option>`
  ).join('');

  // Group tools by category
  const cats = {};
  tools.forEach(t => {
    if (!cats[t.category]) cats[t.category] = [];
    cats[t.category].push(t);
  });

  const catColors = { Network:'var(--accent)', Web:'#E67E22', Auth:'#9B59B6' };

  function toolCard(t) {
    const inst     = t.installed;
    const instBadge = inst
      ? `<span style="font-size:10px;background:#1a3a2a;color:#00E676;padding:2px 8px;border-radius:10px;font-weight:600">✔ installed${t.version ? ' v'+t.version : ''}</span>`
      : `<span style="font-size:10px;background:#3a1a1a;color:#FF5252;padding:2px 8px;border-radius:10px;font-weight:600">✗ not found</span>`;

    const tokenField = t.requires_token ? `
      <div class="form-group" style="margin-top:10px">
        <label style="font-size:10px">JWT Token *</label>
        <input id="tok-${t.name}" type="password" placeholder="eyJhbGci…"
               style="font-family:var(--mono);font-size:12px"
               oninput="previewCommand('${t.name}')">
      </div>` : '';

    const installHint = !inst ? `
      <div style="background:var(--surface-3);border-radius:4px;padding:10px 12px;margin-top:10px;font-size:11px;color:var(--text-muted)">
        <strong style="color:var(--text)">Install:</strong><br>
        <code style="color:var(--accent)">Linux:</code> ${t.install.linux}<br>
        <code style="color:var(--accent)">macOS:</code> ${t.install.mac}
      </div>` : '';

    return `
    <div id="card-${t.name}" style="background:var(--surface-2);border:1px solid var(--border);border-radius:8px;padding:16px;margin-bottom:12px;opacity:${inst?1:0.7}">
      <div style="display:flex;align-items:flex-start;gap:12px">
        <div>
          <input type="checkbox" id="chk-${t.name}" ${inst?'checked':''} ${inst?'':''}
                 style="width:auto;margin-top:3px"
                 onchange="toggleToolCard('${t.name}')">
        </div>
        <div style="flex:1">
          <div style="display:flex;align-items:center;gap:10px;margin-bottom:4px;flex-wrap:wrap">
            <span style="font-size:18px">${t.icon}</span>
            <strong style="font-size:15px">${t.label}</strong>
            ${instBadge}
            <span style="font-size:11px;color:var(--text-muted)">${t.category}</span>
          </div>
          <div style="font-size:13px;color:var(--text-muted);margin-bottom:10px;line-height:1.5">${t.description}</div>

          <div id="tool-fields-${t.name}">
            <div class="form-group" style="margin-bottom:8px">
              <label style="font-size:10px">Target URL / IP *</label>
              <input id="tgt-${t.name}" placeholder="${t.category==='Network'?'192.168.1.0/24 or 10.0.0.1':'https://target.com'}"
                     style="font-family:var(--mono);font-size:13px"
                     oninput="previewCommand('${t.name}')">
            </div>
            <div class="form-group" style="margin-bottom:8px">
              <label style="font-size:10px">Flags / Options
                <span style="color:var(--text-muted);font-weight:400;text-transform:none;letter-spacing:0">(leave blank for recommended defaults)</span>
              </label>
              <input id="flags-${t.name}" value="${t.default_flags}"
                     style="font-family:var(--mono);font-size:12px"
                     oninput="previewCommand('${t.name}')">
            </div>
            ${tokenField}

            <div style="margin-top:10px">
              <div style="font-size:10px;letter-spacing:1px;text-transform:uppercase;color:var(--text-muted);margin-bottom:5px">Command Preview</div>
              <div id="preview-${t.name}" class="terminal" style="display:block;min-height:32px;padding:8px 12px;font-size:12px;color:var(--accent);word-break:break-all">${t.command_template.replace('{target}','<target>').replace('{output_file}','<auto>').replace('{script_file}','<auto>').replace('{token}','<token>')}</div>
            </div>

            <div style="margin-top:8px;font-size:11px;color:var(--text-muted)">
              💡 ${t.hint}
              ${t.wstg ? `<span style="margin-left:8px;color:var(--accent)">${t.wstg}</span>` : ''}
            </div>
            ${installHint}
          </div>
        </div>
      </div>
    </div>`;
  }

  const toolsHTML = Object.entries(cats).map(([cat, catTools]) => `
    <div style="margin-bottom:8px">
      <div style="font-size:11px;letter-spacing:3px;text-transform:uppercase;color:${catColors[cat]||'var(--text-muted)'};margin-bottom:10px;padding-bottom:6px;border-bottom:1px solid var(--border)">
        ${cat}
      </div>
      ${catTools.map(toolCard).join('')}
    </div>`).join('');

  document.getElementById('page-content').innerHTML = `
    <div style="display:grid;grid-template-columns:1fr 320px;gap:24px;align-items:start">
      <div>
        <div class="card" style="margin-bottom:20px">
          <div class="card-header">
            <span class="card-title">🚀 Scan Launcher</span>
          </div>
          <div class="card-body">
            <p style="font-size:13px;color:var(--text-muted);line-height:1.7;margin-bottom:20px">
              Select the tools you want to run, set your target for each, customise flags if needed,
              then launch all selected tools as background jobs. Output streams live and findings
              are automatically imported when each tool finishes.
            </p>
            <div class="form-row" style="margin-bottom:20px">
              <div class="form-group">
                <label>Engagement (save all findings to)</label>
                <select id="launcher-eng">${engOptions}</select>
              </div>
              <div class="form-group" style="max-width:240px">
                <label>Default Target
                  <span style="color:var(--text-muted);font-weight:400;text-transform:none;letter-spacing:0">(fills all targets at once)</span>
                </label>
                <input id="launcher-global-target" placeholder="https://target.com or 10.0.0.1"
                       style="font-family:var(--mono);font-size:13px"
                       oninput="applyGlobalTarget()">
              </div>
            </div>
            <div style="display:flex;gap:10px;margin-bottom:20px;flex-wrap:wrap">
              <button class="btn btn-outline btn-sm" onclick="selectAllTools(true)">Select All</button>
              <button class="btn btn-outline btn-sm" onclick="selectAllTools(false)">Deselect All</button>
              <button class="btn btn-outline btn-sm" onclick="selectInstalledTools()">Select Installed Only</button>
            </div>
          </div>
        </div>

        ${toolsHTML}

        <div style="margin-top:20px;display:flex;gap:12px;align-items:center">
          <button class="btn btn-primary" id="launch-btn" onclick="launchScans()" style="padding:12px 32px;font-size:15px">
            🚀 Launch Selected Scans
          </button>
          <span id="launch-status" style="font-size:13px;color:var(--text-muted)"></span>
        </div>
      </div>

      <!-- Live jobs panel -->
      <div style="position:sticky;top:80px">
        <div class="card">
          <div class="card-header"><span class="card-title">Live Results</span><span id="jobs-summary" style="font-size:12px;color:var(--text-muted)">No scans running</span></div>
          <div id="jobs-panel" style="padding:16px;min-height:120px">
            <div style="color:var(--text-muted);font-size:13px;text-align:center;padding:24px">
              Configure and launch scans to see live results here.
            </div>
          </div>
        </div>
      </div>
    </div>`;

  // Store tool list for JS use
  window._launcherTools = tools;
}

// ── Launcher helpers ──────────────────────────────────────────────────────────

function applyGlobalTarget() {
  const val = document.getElementById('launcher-global-target').value;
  if (!val) return;
  window._launcherTools && window._launcherTools.forEach(t => {
    const el = document.getElementById('tgt-'+t.name);
    if (el && !el.value) {
      el.value = val;
      previewCommand(t.name);
    }
  });
}

function selectAllTools(checked) {
  window._launcherTools && window._launcherTools.forEach(t => {
    const chk = document.getElementById('chk-'+t.name);
    if (chk) { chk.checked = checked; toggleToolCard(t.name); }
  });
}

function selectInstalledTools() {
  window._launcherTools && window._launcherTools.forEach(t => {
    const chk = document.getElementById('chk-'+t.name);
    if (chk) { chk.checked = t.installed; toggleToolCard(t.name); }
  });
}

function toggleToolCard(toolName) {
  const chk    = document.getElementById('chk-'+toolName);
  const fields = document.getElementById('tool-fields-'+toolName);
  const card   = document.getElementById('card-'+toolName);
  if (!chk) return;
  const enabled = chk.checked;
  if (fields) fields.style.opacity = enabled ? '1' : '0.4';
  if (card)   card.style.borderColor = enabled ? 'var(--accent)' : 'var(--border)';
}

async function previewCommand(toolName) {
  const target = document.getElementById('tgt-'+toolName)?.value.trim() || '';
  const flags  = document.getElementById('flags-'+toolName)?.value.trim() || '';
  const token  = document.getElementById('tok-'+toolName)?.value.trim() || '';
  const el     = document.getElementById('preview-'+toolName);
  if (!el) return;

  if (!target) {
    el.textContent = '(enter a target to preview the command)';
    el.style.color = 'var(--text-muted)';
    return;
  }

  try {
    const r = await post('/launcher/preview', { tool: toolName, target, custom_flags: flags, token });
    if (r.ok) {
      el.textContent = r.command;
      el.style.color = 'var(--accent)';
    } else {
      el.textContent = '⚠ ' + (r.error || 'Preview error');
      el.style.color = 'var(--orange)';
    }
  } catch(e) {
    el.textContent = target ? `${toolName} ... ${target}` : '';
  }
}

let _launcherPollTimer = null;

async function launchScans() {
  const eid = document.getElementById('launcher-eng')?.value;
  if (!eid) { toast('Select an engagement', 'error'); return; }

  const toolsConfig = [];
  (window._launcherTools || []).forEach(t => {
    const chk    = document.getElementById('chk-'+t.name);
    const target = document.getElementById('tgt-'+t.name)?.value.trim() || '';
    const flags  = document.getElementById('flags-'+t.name)?.value.trim() || '';
    const token  = document.getElementById('tok-'+t.name)?.value.trim() || '';

    toolsConfig.push({
      tool:         t.name,
      target:       target,
      custom_flags: flags,
      token:        token,
      enabled:      chk?.checked && !!target,
    });
  });

  const enabled = toolsConfig.filter(t => t.enabled);
  if (!enabled.length) {
    toast('No tools enabled with a target — tick tools and fill in targets', 'error');
    return;
  }

  const btn    = document.getElementById('launch-btn');
  const status = document.getElementById('launch-status');
  btn.disabled   = true;
  btn.textContent = '⏳ Launching…';
  status.textContent = '';

  const r = await post('/launcher/launch', {
    engagement_id: eid,
    tools:         toolsConfig,
  });

  if (r.error) {
    toast(r.error, 'error');
    btn.disabled   = false;
    btn.textContent = '🚀 Launch Selected Scans';
    return;
  }

  const sessionId = r.session_id;
  toast(`${r.launched} scan(s) launched!`);
  btn.textContent = '🔄 Scans Running…';
  status.textContent = `Session: ${sessionId} · ${r.launched} tool(s)`;

  // Build job cards
  _buildJobCards(r.job_ids);

  // Start polling
  if (_launcherPollTimer) clearInterval(_launcherPollTimer);
  _launcherPollTimer = setInterval(async () => {
    const sess = await api('/launcher/session/'+sessionId);
    if (sess.error) { clearInterval(_launcherPollTimer); return; }

    _updateJobCards(sess.jobs);
    document.getElementById('jobs-summary').textContent =
      `${sess.jobs.filter(j=>j.status==='done').length}/${sess.jobs.length} done · ${sess.total_findings} findings`;

    if (sess.all_done) {
      clearInterval(_launcherPollTimer);
      btn.disabled   = false;
      btn.textContent = '🚀 Launch Selected Scans';
      const total = sess.total_findings;
      toast(`All scans complete — ${total} findings imported!`);
      status.textContent = `✔ Complete · ${total} total findings`;
    }
  }, 1500);
}

function _buildJobCards(jobIds) {
  const panel = document.getElementById('jobs-panel');
  if (!panel) return;
  panel.innerHTML = jobIds.map(jid => {
    const toolName = jid.split('_')[1] || jid;
    const reg      = (window._launcherTools || []).find(t => t.name === toolName) || {};
    return `<div id="jobcard-${jid}" style="margin-bottom:14px;border:1px solid var(--border);border-radius:6px;overflow:hidden">
      <div style="display:flex;align-items:center;gap:8px;padding:8px 12px;background:var(--surface-2);border-bottom:1px solid var(--border)">
        <span style="font-size:16px">${reg.icon || '🔧'}</span>
        <strong style="font-size:13px">${reg.label || toolName}</strong>
        <span id="jobstatus-${jid}" style="margin-left:auto;font-size:11px;color:var(--text-muted)">pending</span>
      </div>
      <div id="joblog-${jid}" class="terminal" style="display:block;max-height:160px;overflow-y:auto;font-size:11px;padding:8px 10px;min-height:32px;line-height:1.5">
        <span style="color:var(--text-muted)">Waiting to start…</span>
      </div>
    </div>`;
  }).join('');
}

const _jobLineOffsets = {};

async function _updateJobCards(jobs) {
  for (const job of jobs) {
    const jid    = job.job_id;
    const logEl  = document.getElementById('joblog-'+jid);
    const statEl = document.getElementById('jobstatus-'+jid);
    const card   = document.getElementById('jobcard-'+jid);
    if (!logEl) continue;

    // Poll new lines
    const after = _jobLineOffsets[jid] || 0;
    const r = await api('/launcher/job/'+jid+'?after='+after).catch(() => null);
    if (!r) continue;

    const newLines = r.new_lines || [];
    if (newLines.length > 0) {
      if (_jobLineOffsets[jid] === 0 || !_jobLineOffsets[jid]) logEl.innerHTML = '';
      newLines.forEach(line => {
        const d   = document.createElement('div');
        d.style.color = line.startsWith('✗') || line.startsWith('⚠') ? '#FF9100'
                       : line.startsWith('✔') ? '#00E676'
                       : line.startsWith('▶') ? 'var(--accent)'
                       : 'var(--text)';
        d.textContent = line;
        logEl.appendChild(d);
      });
      logEl.scrollTop = logEl.scrollHeight;
      _jobLineOffsets[jid] = r.total_lines;
    }

    // Update status badge
    if (statEl) {
      const statusColors = {
        pending: 'var(--text-muted)', running: 'var(--accent)',
        done: '#00E676', error: '#FF5252', skipped: '#FF9100'
      };
      const icons = { pending:'⏳', running:'🔄', done:'✔', error:'✗', skipped:'—' };
      statEl.textContent = `${icons[job.status]||''} ${job.status}${job.findings_added ? ' · '+job.findings_added+' findings' : ''}`;
      statEl.style.color  = statusColors[job.status] || 'var(--text-muted)';
    }

    // Color the card border
    if (card) {
      const borderColors = { done:'#00E676', error:'#FF5252', running:'var(--accent)' };
      card.style.borderColor = borderColors[job.status] || 'var(--border)';
    }
  }
}

// ── SETTINGS PAGE ─────────────────────────────────────────────────────────────
async function pageSettings() {
  document.getElementById('topbar-title').textContent = 'Settings';
  document.getElementById('topbar-actions').innerHTML = '';
  const cfg = await api('/config');

  document.getElementById('page-content').innerHTML = `
    <div style="max-width:600px">
      <div class="card">
        <div class="card-header"><span class="card-title">Default Report Metadata</span></div>
        <div class="card-body">
          <p style="color:var(--text-muted);font-size:13px;margin-bottom:20px">
            These defaults pre-fill the report generation form so you don't re-enter them every time.
          </p>
          <div class="form-group"><label>Consulting Company Name</label>
            <input id="cfg-company" value="${cfg.company||''}" placeholder="SecureOps Ltd">
          </div>
          <div class="form-group"><label>Your Name (Lead Pentester)</label>
            <input id="cfg-lead" value="${cfg.lead_pentester||''}" placeholder="Jane Smith">
          </div>
          <div class="form-group"><label>Default Report Template</label>
            <select id="cfg-tmpl">
              ${['professional','executive','remediation'].map(t =>
                `<option value="${t}" ${cfg.default_template===t?'selected':''}>${t}</option>`
              ).join('')}
            </select>
          </div>
          <div class="form-group">
            <label style="display:flex;align-items:center;gap:10px;text-transform:none;letter-spacing:0;font-size:14px;cursor:pointer">
              <input type="checkbox" id="cfg-dedup" ${cfg.auto_deduplicate?'checked':''} style="width:auto">
              Auto-deduplicate findings on import
            </label>
          </div>
          <button class="btn btn-primary" onclick="saveSettings()">Save Settings</button>
          <div id="cfg-status" style="margin-top:12px;font-size:13px;color:var(--green)"></div>
        </div>
      </div>

      <div class="card">
        <div class="card-header"><span class="card-title">Data & Storage</span></div>
        <div class="card-body">
          <div style="font-size:14px;color:var(--text-muted);line-height:1.8">
            <div>Database: <code style="font-family:var(--mono)">${cfg.db_path||'~/.penreport/penreport.db'}</code></div>
            <div>Reports:  <code style="font-family:var(--mono)">${cfg.reports_dir||'~/.penreport/reports'}</code></div>
          </div>
        </div>
      </div>

      <div class="card">
        <div class="card-header"><span class="card-title">About</span></div>
        <div class="card-body" style="font-size:14px;line-height:1.8;color:var(--text-muted)">
          <div><strong style="color:var(--text)">PenReport v2</strong></div>
          <div>Templates: professional · executive · remediation</div>
          <div>Parsers: nmap · nikto · wapiti · w3af · jwt_tool</div>
          <div>Features: CVSS v3.1 estimation · deduplication · PDF export · retest tracking</div>
        </div>
      </div>
    </div>`;
}

async function saveSettings() {
  const payload = {
    company:          document.getElementById('cfg-company').value,
    lead_pentester:   document.getElementById('cfg-lead').value,
    default_template: document.getElementById('cfg-tmpl').value,
    auto_deduplicate: document.getElementById('cfg-dedup').checked,
  };
  await fetch('/api/config', {
    method:'PUT', headers:{'Content-Type':'application/json'},
    body: JSON.stringify(payload)
  });
  document.getElementById('cfg-status').textContent = '✔ Saved';
  setTimeout(() => { document.getElementById('cfg-status').textContent = ''; }, 2000);
  toast('Settings saved!');
}


// ── EXPORT helpers ────────────────────────────────────────────────────────────
function exportFindings(eid, fmt) {
  window.open(`/api/export/${eid}/${fmt}`, '_blank');
}

// ── ROUTER ─────────────────────────────────────────────────────────────────
const PAGES = {
  dashboard:   pageDashboard,
  clients:     pageClients,
  engagements: pageEngagements,
  launcher:    pageLauncher,
  import:      pageImport,
  findings:    pageFindings,
  reports:     pageReports,
  retest:      pageRetest,
  sessionpt:   pageSessionPT,
  settings:    pageSettings,
};

// Init
init_db_check();

async function init_db_check() {
  document.getElementById('page-content').innerHTML = '<div class="empty"><div class="spinner"></div><p style="margin-top:16px">Loading...</p></div>';
  showPage('dashboard');
}
</script>
</body>
</html>"""


if __name__ == "__main__":
    init_db()
    from db.migrations import migrate
    migrate()
    print("\n  ╔═══════════════════════════════════╗")
    print("  ║      PenReport Web Interface      ║")
    print("  ╚═══════════════════════════════════╝")
    print(f"\n  → http://localhost:5000\n")
    app.run(debug=False, host="0.0.0.0", port=5000)
