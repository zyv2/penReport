#!/usr/bin/env python3
"""
setup.py — Install PenReport CLI and web dependencies
Run: python3 setup.py
"""

import os
import sys
import subprocess
import shutil

BANNER = """
  ╔═══════════════════════════════════════════════╗
  ║          PenReport Setup & Installer          ║
  ║   Automated Pentest Report Generator          ║
  ╚═══════════════════════════════════════════════╝
"""

def run(cmd, desc=""):
    if desc:
        print(f"  → {desc}...")
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if result.returncode != 0:
        print(f"    ✗ Warning: {result.stderr.strip()}")
    return result.returncode == 0

def main():
    print(BANNER)

    # Install Python deps
    print("  [1/4] Installing Python dependencies...")
    run("pip3 install flask --break-system-packages 2>/dev/null || pip install flask", "Flask")

    # Create data dirs
    print("\n  [2/4] Creating data directories...")
    dirs = [
        os.path.expanduser("~/.penreport"),
        os.path.expanduser("~/.penreport/reports"),
    ]
    for d in dirs:
        os.makedirs(d, exist_ok=True)
        print(f"    ✔ {d}")

    # Install CLI
    print("\n  [3/4] Installing CLI tool...")
    src = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cli", "penreport.py")
    
    # Create wrapper script
    wrapper_content = f"""#!/bin/bash
cd {os.path.dirname(os.path.abspath(__file__))}
python3 cli/penreport.py "$@"
"""
    wrapper_path = "/usr/local/bin/penreport"
    try:
        with open(wrapper_path, "w") as f:
            f.write(wrapper_content)
        os.chmod(wrapper_path, 0o755)
        print(f"    ✔ CLI installed at {wrapper_path}")
    except PermissionError:
        local_bin = os.path.expanduser("~/.local/bin")
        os.makedirs(local_bin, exist_ok=True)
        wrapper_path = os.path.join(local_bin, "penreport")
        with open(wrapper_path, "w") as f:
            f.write(wrapper_content)
        os.chmod(wrapper_path, 0o755)
        print(f"    ✔ CLI installed at {wrapper_path}")
        print(f"    ⚠ Add {local_bin} to PATH: export PATH=$PATH:{local_bin}")

    # Init database
    print("\n  [4/4] Initializing database...")
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from db.database import init_db
    init_db()
    print(f"    ✔ Database at {os.path.expanduser('~/.penreport/penreport.db')}")

    print("""
  ══════════════════════════════════════════════════
  ✔ PenReport installed successfully!

  CLI Usage:
    penreport client new
    penreport engagement new --client 1
    nmap -sV target | penreport import --engagement 1 --tool nmap
    nikto -h http://target | penreport import --engagement 1 --tool nikto
    penreport report generate --engagement 1 --open

  Web Interface:
    python3 web/app.py
    Open: http://localhost:5000

  Pipe examples:
    nmap -sV 10.0.0.0/24 | penreport import --engagement 1
    nikto -h http://target.com -Format xml | penreport import --engagement 1
    python3 jwt_tool.py <token> -M pb | penreport import --engagement 1
  ══════════════════════════════════════════════════
""")

if __name__ == "__main__":
    main()
