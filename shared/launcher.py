"""
shared/launcher.py — Scan Launcher
═══════════════════════════════════════════════════════════════════════════════

Manages running the five supported tools (nmap, nikto, wapiti, w3af, jwt_tool)
as background jobs with:
  • Pre-defined best-practice command templates editable per run
  • Real-time output streaming via job status polling
  • Auto-import of findings on completion
  • Per-tool install detection and install instructions
  • w3af script file generation

Each job has a unique ID and stores:
  { status, tool, command, output_lines, findings_added, error, start_time, end_time }
"""

import os
import sys
import shutil
import subprocess
import threading
import tempfile
import time
import json
import re
from datetime import datetime
from typing import Optional, List, Dict, Callable

# ── Tool definitions ──────────────────────────────────────────────────────────

TOOL_REGISTRY = {
    "nmap": {
        "label":       "nmap",
        "description": "Network port scanner — discovers open ports, services, OS fingerprints",
        "icon":        "🗺",
        "binary":      "nmap",
        "install": {
            "linux":   "sudo apt install nmap",
            "mac":     "brew install nmap",
            "windows": "choco install nmap  OR  https://nmap.org/download",
        },
        # {target} is substituted at runtime
        "default_flags": "-sV -sC -T4 --open",
        "command_template": "nmap -sV -sC -T4 --open {target}",
        "output_format": "normal",   # normal text — piped
        "requires_token": False,
        "hint": "Scans ports, detects service versions and runs default NSE scripts",
        "wstg": "WSTG-INFO-01, WSTG-CONF-06",
        "category": "Network",
    },
    "nikto": {
        "label":       "nikto",
        "description": "Web server scanner — checks for misconfigs, outdated software, dangerous files",
        "icon":        "🕷",
        "binary":      "nikto",
        "install": {
            "linux":   "sudo apt install nikto",
            "mac":     "brew install nikto",
            "windows": "perl nikto.pl  (https://github.com/sullo/nikto)",
        },
        "default_flags": "-Tuning 123bde",
        "command_template": "nikto -h {target} -Tuning 123bde",
        "output_format": "normal",
        "requires_token": False,
        "hint": "Tuning 1=Interesting Files, 2=Misconfig, 3=Info Disclosure, b=Software ID, d=XSS, e=Injection",
        "wstg": "WSTG-CONF-02, WSTG-CONF-04, WSTG-CONF-07",
        "category": "Web",
    },
    "wapiti": {
        "label":       "wapiti",
        "description": "Web application DAST scanner — XSS, SQLi, file inclusion, SSRF, CSRF",
        "icon":        "⚔",
        "binary":      "wapiti",
        "install": {
            "linux":   "pip install wapiti3",
            "mac":     "pip install wapiti3",
            "windows": "pip install wapiti3",
        },
        "default_flags": "--level 2",
        "command_template": "wapiti -u {target} -f json -o {output_file} --level 2 --flush-session",
        "output_format": "json_file",  # writes to a temp file
        "requires_token": False,
        "hint": "Level 2 = follow links, test all forms. Saves JSON to temp file for parsing",
        "wstg": "WSTG-INPV-01 through WSTG-INPV-12",
        "category": "Web",
    },
    "w3af": {
        "label":       "w3af",
        "description": "Web Application Attack and Audit Framework — comprehensive DAST",
        "icon":        "🔱",
        "binary":      "w3af_console",
        "install": {
            "linux":   "git clone https://github.com/andresriancho/w3af && pip install -r w3af/requirements.txt",
            "mac":     "git clone https://github.com/andresriancho/w3af",
            "windows": "Docker: docker pull andresriancho/w3af",
        },
        "default_flags": "",
        "command_template": "w3af_console -s {script_file}",
        "output_format": "script_xml",  # generates a script file, reads XML output
        "requires_token": False,
        "hint": "Generates a w3af script targeting the URL, captures XML output",
        "wstg": "WSTG-INPV-01 through WSTG-INPV-19",
        "category": "Web",
    },
    "jwt_tool": {
        "label":       "jwt_tool",
        "description": "JWT security tester — alg confusion, alg:none, key brute-force, claim manipulation",
        "icon":        "🔑",
        "binary":      "python3",  # invoked as: python3 jwt_tool.py
        "install": {
            "linux":   "git clone https://github.com/ticarpi/jwt_tool && pip install -r jwt_tool/requirements.txt",
            "mac":     "git clone https://github.com/ticarpi/jwt_tool",
            "windows": "git clone https://github.com/ticarpi/jwt_tool",
        },
        "default_flags": "-M pb",
        "command_template": "python3 jwt_tool.py {token} -t {target} -M pb",
        "output_format": "normal",
        "requires_token": True,
        "hint": "Mode pb = playbook (all common attacks). Requires a valid JWT token to test with",
        "wstg": "WSTG-SESS-10",
        "category": "Auth",
    },
}

# ── Install detection ─────────────────────────────────────────────────────────

def check_tool_installed(tool_name: str) -> Dict:
    """Check if a tool is installed and return status info."""
    reg = TOOL_REGISTRY.get(tool_name, {})
    binary = reg.get("binary", tool_name)

    if tool_name == "jwt_tool":
        # Special case: look for jwt_tool.py
        paths = [
            shutil.which("jwt_tool"),
            os.path.expanduser("~/tools/jwt_tool/jwt_tool.py"),
            os.path.expanduser("~/.local/bin/jwt_tool.py"),
            "/usr/local/bin/jwt_tool.py",
            "./jwt_tool.py",
        ]
        found_path = next((p for p in paths if p and os.path.exists(p)), None)
        # Also check if it's a pip-installed script
        if not found_path:
            found_path = shutil.which("jwt_tool")
        return {
            "installed": bool(found_path),
            "path":      found_path or "",
            "version":   "",
        }

    if tool_name == "w3af":
        path = shutil.which("w3af_console") or shutil.which("w3af")
        return {
            "installed": bool(path),
            "path":      path or "",
            "version":   "",
        }

    path = shutil.which(binary)
    if not path:
        return {"installed": False, "path": "", "version": ""}

    # Try to get version
    version = ""
    try:
        result = subprocess.run(
            [binary, "--version"],
            capture_output=True, text=True, timeout=5
        )
        out = (result.stdout + result.stderr).strip()
        m = re.search(r"(\d+\.\d+[\.\d]*)", out)
        if m:
            version = m.group(1)
    except Exception:
        pass

    return {"installed": True, "path": path, "version": version}


def get_all_tool_statuses() -> Dict:
    """Return install status for all tools."""
    return {name: check_tool_installed(name) for name in TOOL_REGISTRY}


# ── Command builder ───────────────────────────────────────────────────────────

def build_command(tool_name: str, target: str,
                  custom_flags: str = "",
                  token: str = "") -> Dict:
    """
    Build the actual command list and any supporting files (e.g. w3af script).
    Returns: { cmd: List[str], output_file: str|None, script_file: str|None, display: str }
    """
    reg = TOOL_REGISTRY.get(tool_name)
    if not reg:
        raise ValueError(f"Unknown tool: {tool_name}")

    cmd:         List[str] = []
    output_file: Optional[str] = None
    script_file: Optional[str] = None

    if tool_name == "nmap":
        flags = (custom_flags or reg["default_flags"]).split()
        cmd   = ["nmap"] + flags + [target]

    elif tool_name == "nikto":
        flags = (custom_flags or reg["default_flags"]).split()
        cmd   = ["nikto", "-h", target] + flags

    elif tool_name == "wapiti":
        output_file = tempfile.mktemp(suffix=".json", prefix="wapiti_penreport_")
        flags = (custom_flags or "--level 2").split()
        cmd   = ["wapiti", "-u", target, "-f", "json", "-o", output_file,
                 "--flush-session"] + flags

    elif tool_name == "w3af":
        script_file  = _generate_w3af_script(target)
        output_file  = script_file.replace(".w3af", "_output.xml")
        cmd          = ["w3af_console", "-s", script_file]

    elif tool_name == "jwt_tool":
        if not token:
            raise ValueError("jwt_tool requires a JWT token")
        jwt_path = _find_jwt_tool()
        flags    = (custom_flags or "-M pb").split()
        cmd      = ["python3", jwt_path, token, "-t", target] + flags

    else:
        raise ValueError(f"Unknown tool: {tool_name}")

    display = " ".join(cmd)
    return {
        "cmd":         cmd,
        "output_file": output_file,
        "script_file": script_file,
        "display":     display,
    }


def _find_jwt_tool() -> str:
    """Locate jwt_tool.py on disk."""
    candidates = [
        shutil.which("jwt_tool"),
        os.path.expanduser("~/tools/jwt_tool/jwt_tool.py"),
        os.path.expanduser("~/.local/bin/jwt_tool.py"),
        "/usr/local/bin/jwt_tool.py",
        "./jwt_tool.py",
        "jwt_tool.py",
    ]
    for p in candidates:
        if p and os.path.exists(p):
            return p
    return "jwt_tool.py"  # will fail gracefully at runtime


def _generate_w3af_script(target: str) -> str:
    """Generate a w3af script file for a given target."""
    script_file = tempfile.mktemp(suffix=".w3af", prefix="penreport_w3af_")
    output_file = script_file.replace(".w3af", "_output.xml")

    script = f"""# PenReport auto-generated w3af script
# Target: {target}

plugins
output xmlfile
output config xmlfile
set output_file {output_file}
back

crawl web_spider
crawl config web_spider
set only_forward True
back

audit xss
audit sqli
audit csrf
audit file_upload
audit path_traversal
audit os_commanding
audit lfi
audit rfi
audit xxe
audit ssti
audit cors_origin
audit open_redirect

grep http_auth_detect
grep feeds
grep private_ip
grep strange_headers
grep html_comments

back
target
set target {target}
back
start
exit
"""
    with open(script_file, "w") as f:
        f.write(script)
    return script_file


# ── Job runner ────────────────────────────────────────────────────────────────

# Global job store: { job_id: Job }
_jobs: Dict[str, dict] = {}
_jobs_lock = threading.Lock()


def _new_job(job_id: str, tool: str, target: str, engagement_id: int,
             cmd_display: str) -> dict:
    job = {
        "job_id":        job_id,
        "tool":          tool,
        "target":        target,
        "engagement_id": engagement_id,
        "command":       cmd_display,
        "status":        "pending",   # pending | running | done | error | skipped
        "output_lines":  [],          # streamed stdout lines
        "findings_added": 0,
        "error":         "",
        "start_time":    None,
        "end_time":      None,
        "returncode":    None,
    }
    with _jobs_lock:
        _jobs[job_id] = job
    return job


def get_job(job_id: str) -> Optional[dict]:
    with _jobs_lock:
        return dict(_jobs[job_id]) if job_id in _jobs else None


def get_jobs_for_session(session_id: str) -> List[dict]:
    """Return all jobs that belong to a launcher session (session_id prefix)."""
    with _jobs_lock:
        return [dict(j) for jid, j in _jobs.items()
                if jid.startswith(session_id)]


def run_tool_job(job_id: str, cmd: List[str], output_file: Optional[str],
                 script_file: Optional[str],
                 tool_name: str, engagement_id: int,
                 on_line: Optional[Callable] = None):
    """
    Execute a tool in a background thread.
    Streams stdout line-by-line into job["output_lines"].
    When done, parses output and imports findings.
    """
    with _jobs_lock:
        if job_id not in _jobs:
            return
        _jobs[job_id]["status"]     = "running"
        _jobs[job_id]["start_time"] = datetime.now().isoformat()

    def _append(line: str):
        with _jobs_lock:
            if job_id in _jobs:
                _jobs[job_id]["output_lines"].append(line.rstrip())
                # Cap at 2000 lines to avoid memory bloat
                if len(_jobs[job_id]["output_lines"]) > 2000:
                    _jobs[job_id]["output_lines"] = _jobs[job_id]["output_lines"][-2000:]

    # Check binary exists
    binary = cmd[0]
    if not shutil.which(binary):
        _append(f"✗ '{binary}' not found in PATH. Install it first.")
        if tool_name in TOOL_REGISTRY:
            inst = TOOL_REGISTRY[tool_name]["install"]
            _append(f"  Linux:   {inst.get('linux','')}")
            _append(f"  macOS:   {inst.get('mac','')}")
        with _jobs_lock:
            if job_id in _jobs:
                _jobs[job_id]["status"]   = "error"
                _jobs[job_id]["error"]    = f"{binary} not found in PATH"
                _jobs[job_id]["end_time"] = datetime.now().isoformat()
        return

    _append(f"▶ {' '.join(cmd)}")
    _append("─" * 60)

    raw_output = ""
    returncode = 0

    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,  # merge stderr so user sees all output
            text=True,
            bufsize=1,
        )
        lines = []
        for line in proc.stdout:
            stripped = line.rstrip()
            _append(stripped)
            lines.append(line)
            if on_line:
                on_line(stripped)
        proc.wait()
        returncode = proc.returncode
        raw_output = "".join(lines)

    except Exception as e:
        _append(f"✗ Process error: {e}")
        with _jobs_lock:
            if job_id in _jobs:
                _jobs[job_id]["status"]   = "error"
                _jobs[job_id]["error"]    = str(e)
                _jobs[job_id]["end_time"] = datetime.now().isoformat()
        return

    # For tools with output files (wapiti JSON, w3af XML)
    if output_file and os.path.exists(output_file):
        try:
            with open(output_file) as f:
                raw_output = f.read()
            _append(f"✔ Output file read: {output_file}")
            os.unlink(output_file)
        except Exception as e:
            _append(f"⚠ Could not read output file: {e}")

    # Clean up w3af script
    if script_file and os.path.exists(script_file):
        try:
            os.unlink(script_file)
        except Exception:
            pass

    _append("─" * 60)

    # Parse and import findings
    findings_added = 0
    if raw_output.strip():
        try:
            _root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            sys.path.insert(0, _root)
            from parsers import parse_output
            from db.database import add_finding, store_raw_scan

            result   = parse_output(raw_output, tool_name)
            findings = result.get("raw_findings", [])
            store_raw_scan(engagement_id, tool_name, raw_output, result)

            for f in findings:
                add_finding(engagement_id, f)
                findings_added += 1

            _append(f"✔ Parsed {len(findings)} finding(s) — {findings_added} imported")
        except Exception as e:
            _append(f"⚠ Import error: {e}")
    else:
        _append("⚠ No output captured to parse")

    with _jobs_lock:
        if job_id in _jobs:
            _jobs[job_id]["status"]        = "done" if returncode == 0 else "error"
            _jobs[job_id]["findings_added"] = findings_added
            _jobs[job_id]["returncode"]    = returncode
            _jobs[job_id]["end_time"]      = datetime.now().isoformat()
            if returncode != 0:
                _jobs[job_id]["error"] = f"Process exited with code {returncode}"


def launch_session(session_id: str, tools_config: List[Dict],
                   engagement_id: int) -> List[str]:
    """
    Launch multiple tools as background jobs.

    tools_config: list of {
        tool:         str   (nmap / nikto / wapiti / w3af / jwt_tool)
        target:       str
        custom_flags: str   (optional override)
        token:        str   (jwt_tool only)
        enabled:      bool
    }

    Returns list of job_ids in order.
    """
    job_ids = []
    for i, tc in enumerate(tools_config):
        if not tc.get("enabled", True):
            continue

        tool   = tc["tool"]
        target = tc.get("target", "").strip()
        flags  = tc.get("custom_flags", "")
        token  = tc.get("token", "")

        if not target:
            continue

        try:
            built = build_command(tool, target, flags, token)
        except ValueError as e:
            # Skip tools with config errors (e.g. jwt_tool without token)
            job_id = f"{session_id}_{tool}"
            _new_job(job_id, tool, target, engagement_id, f"CONFIG ERROR: {e}")
            with _jobs_lock:
                _jobs[job_id]["status"] = "error"
                _jobs[job_id]["error"]  = str(e)
            job_ids.append(job_id)
            continue

        job_id = f"{session_id}_{tool}"
        _new_job(job_id, tool, target, engagement_id, built["display"])
        job_ids.append(job_id)

        t = threading.Thread(
            target=run_tool_job,
            args=(job_id, built["cmd"], built["output_file"],
                  built["script_file"], tool, engagement_id),
            daemon=True,
        )
        t.start()
        # Small stagger so tools don't all hammer the target simultaneously
        time.sleep(0.3)

    return job_ids
