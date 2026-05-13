"""
shared/scanner.py — Thin wrapper that runs a pentest tool and pipes
its output directly into the PenReport parser+importer.

Usage (called by CLI `penreport scan`):
    penreport scan nmap    --target 192.168.1.0/24 --engagement 1
    penreport scan nikto   --target http://target.com --engagement 1
    penreport scan wapiti  --target http://target.com --engagement 1
    penreport scan jwt     --token eyJ... --target http://target/api --engagement 1

Each tool invocation builds a safe argument list, streams stdout in real
time to the terminal (so the pentester sees progress), and captures it
simultaneously for parsing. stderr goes straight to terminal.
"""

import subprocess
import sys
import shutil
import tempfile
import os
from typing import Optional, List, Tuple


# ── Tool command builders ─────────────────────────────────────────────────────

def _nmap_cmd(target: str, flags: str = "") -> Tuple[List[str], str]:
    """Returns (cmd_list, tool_name)."""
    base = ["nmap", "-sV", "-sC", "--open"]
    if flags:
        base += flags.split()
    base += [target]
    return base, "nmap"


def _nikto_cmd(target: str, flags: str = "") -> Tuple[List[str], str]:
    base = ["nikto", "-h", target]
    if flags:
        base += flags.split()
    return base, "nikto"


def _wapiti_cmd(target: str, flags: str = "") -> Tuple[List[str], str]:
    # Write JSON to a temp file, then we read it back
    outfile = tempfile.mktemp(suffix=".json", prefix="wapiti_")
    base = ["wapiti", "-u", target, "-f", "json", "-o", outfile, "--flush-session"]
    if flags:
        base += flags.split()
    return base, "wapiti", outfile


def _jwt_cmd(token: str, target: str, mode: str = "pb",
             flags: str = "") -> Tuple[List[str], str]:
    jwt_tool = shutil.which("jwt_tool") or shutil.which("python3")
    if jwt_tool and jwt_tool.endswith("python3"):
        # Try common install paths
        for p in ["/usr/local/bin/jwt_tool.py", "~/tools/jwt_tool/jwt_tool.py",
                  "./jwt_tool.py", "jwt_tool.py"]:
            p = os.path.expanduser(p)
            if os.path.exists(p):
                jwt_tool = ["python3", p]
                break
        else:
            jwt_tool = ["python3", "jwt_tool.py"]
    else:
        jwt_tool = [jwt_tool] if jwt_tool else ["jwt_tool"]

    base = jwt_tool + [token, "-t", target, "-M", mode]
    if flags:
        base += flags.split()
    return base, "jwt_tool"


# ── Runner ────────────────────────────────────────────────────────────────────

class ScanRunner:
    """
    Runs a tool, streams output to stdout, and returns the captured output
    for parsing. Uses a tee-like approach: output visible AND captured.
    """

    def run(self, cmd: List[str], tool: str,
            output_file: Optional[str] = None) -> Optional[str]:
        """
        Execute cmd. If output_file is set, read from that file after completion
        (used for tools like wapiti that write their own output file).
        Otherwise capture stdout.

        Returns the raw output string, or None on failure.
        """
        binary = cmd[0]
        if not shutil.which(binary):
            print(f"\n  ✗ '{binary}' not found in PATH. Is it installed?")
            if binary == "nmap":
                print("    apt install nmap  OR  brew install nmap")
            elif binary == "nikto":
                print("    apt install nikto  OR  git clone https://github.com/sullo/nikto")
            elif binary == "wapiti":
                print("    pip install wapiti3")
            elif binary == "jwt_tool":
                print("    git clone https://github.com/ticarpi/jwt_tool")
            return None

        print(f"\n  ▶ Running: {' '.join(cmd)}\n")
        print("─" * 70)

        captured = []
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=None,   # stderr goes directly to terminal
                text=True,
                bufsize=1,
            )
            for line in proc.stdout:
                sys.stdout.write(line)
                sys.stdout.flush()
                captured.append(line)
            proc.wait()
        except KeyboardInterrupt:
            print("\n  ⚠ Scan interrupted by user")
            proc.terminate()
            if not captured:
                return None
        except Exception as e:
            print(f"\n  ✗ Scan error: {e}")
            return None

        print("─" * 70)

        # For tools that write their own file (wapiti)
        if output_file and os.path.exists(output_file):
            with open(output_file) as f:
                content = f.read()
            os.unlink(output_file)   # clean up temp file
            return content

        return "".join(captured)


# ── High-level scan() entry point ─────────────────────────────────────────────

def scan_and_import(tool: str, target: str, engagement_id: int,
                    token: Optional[str] = None,
                    mode: str = "pb",
                    flags: str = "",
                    save_raw: bool = True) -> Tuple[int, str]:
    """
    Run tool against target, parse output, return (findings_added, tool_name).
    Raises ValueError for unknown tools.
    """
    runner = ScanRunner()
    output_file = None

    if tool == "nmap":
        cmd, tool_name = _nmap_cmd(target, flags)
    elif tool == "nikto":
        cmd, tool_name = _nikto_cmd(target, flags)
    elif tool == "wapiti":
        result = _wapiti_cmd(target, flags)
        cmd, tool_name, output_file = result
    elif tool in ("jwt", "jwt_tool"):
        if not token:
            raise ValueError("jwt_tool requires --token <jwt>")
        cmd, tool_name = _jwt_cmd(token, target, mode, flags)
    else:
        raise ValueError(f"Unknown tool '{tool}'. Choose: nmap, nikto, wapiti, jwt")

    raw = runner.run(cmd, tool_name, output_file)
    if raw is None:
        return 0, tool_name

    # Parse and store
    import sys, os as _os
    sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
    from parsers import parse_output
    from db.database import add_finding, store_raw_scan

    result  = parse_output(raw, tool_name)
    findings = result.get("raw_findings", [])

    if save_raw:
        scan_cmd_str = " ".join(cmd)
        store_raw_scan(engagement_id, tool_name, raw, result)

    count = 0
    for f in findings:
        add_finding(engagement_id, f)
        count += 1

    return count, tool_name
