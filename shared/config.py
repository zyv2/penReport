"""
shared/config.py — User configuration for PenReport.
Stores defaults (company name, lead name, etc.) so the pentester
doesn't re-enter them every report.

Config file: ~/.penreport/config.json
"""

import os
import json
from typing import Any

CONFIG_PATH = os.path.expanduser("~/.penreport/config.json")

DEFAULTS = {
    "company":          "",
    "lead_pentester":   "",
    "default_template": "professional",
    "reports_dir":      os.path.expanduser("~/.penreport/reports"),
    "db_path":          os.path.expanduser("~/.penreport/penreport.db"),
    "auto_deduplicate": True,
    "auto_open_report": False,
    "dedup_threshold":  0.75,
    "web_host":         "127.0.0.1",
    "web_port":         5000,
}


def load() -> dict:
    """Load config, filling missing keys with defaults."""
    cfg = dict(DEFAULTS)
    if os.path.exists(CONFIG_PATH):
        try:
            with open(CONFIG_PATH) as f:
                saved = json.load(f)
            cfg.update(saved)
        except (json.JSONDecodeError, IOError):
            pass
    return cfg


def save(cfg: dict):
    """Persist config to disk."""
    os.makedirs(os.path.dirname(CONFIG_PATH), exist_ok=True)
    with open(CONFIG_PATH, "w") as f:
        json.dump(cfg, f, indent=2)


def get(key: str, fallback: Any = None) -> Any:
    return load().get(key, fallback)


def set_key(key: str, value: Any):
    cfg = load()
    cfg[key] = value
    save(cfg)


def show() -> str:
    """Pretty-print current config."""
    cfg = load()
    lines = ["  Current configuration:"]
    for k, v in cfg.items():
        lines.append(f"    {k:<22} = {v!r}")
    return "\n".join(lines)
