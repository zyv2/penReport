"""
shared/utils.py — Cross-cutting utilities
  • Finding deduplication (fuzzy title + host match)
  • CVSS v3.1 base score estimator (no network calls)
  • Evidence/notes attachment helpers
  • Severity normalisation
  • Markdown → safe HTML converter
"""

import re
import hashlib
import html
from typing import List, Tuple, Optional


# ── Severity normalisation ────────────────────────────────────────────────────

SEVERITY_ALIASES = {
    "critical": "Critical",
    "crit":     "Critical",
    "high":     "High",
    "med":      "Medium",
    "medium":   "Medium",
    "moderate": "Medium",
    "low":      "Low",
    "info":     "Info",
    "information": "Info",
    "informational": "Info",
    "none":     "Info",
}

def normalise_severity(raw: str) -> str:
    return SEVERITY_ALIASES.get(str(raw).strip().lower(), "Info")


# ── CVSS v3.1 estimator ───────────────────────────────────────────────────────

# Map keyword patterns → (AV, AC, PR, UI, S, C, I, A)
# Each tuple drives a rough CVSSv3.1 base score computation
_CVSS_PROFILES = {
    "rce":          ("N", "L", "N", "N", "C", "H", "H", "H"),   # 10.0
    "sql injection":("N", "L", "N", "N", "C", "H", "H", "H"),   # 10.0
    "xss":          ("N", "L", "N", "R", "C", "L", "L", "N"),   # 6.1
    "csrf":         ("N", "L", "N", "R", "U", "H", "H", "N"),   # 8.8
    "jwt":          ("N", "L", "N", "N", "C", "H", "H", "H"),   # 9.8
    "algorithm":    ("N", "L", "N", "N", "C", "H", "H", "H"),
    "traversal":    ("N", "L", "L", "N", "U", "H", "N", "N"),   # 7.5
    "upload":       ("N", "L", "L", "N", "U", "H", "H", "H"),   # 8.8
    "disclosure":   ("N", "L", "N", "N", "U", "H", "N", "N"),   # 7.5
    "cors":         ("N", "L", "N", "N", "U", "L", "L", "N"),   # 5.4
    "open port":    ("N", "L", "N", "N", "U", "N", "L", "N"),   # 5.3
    "rdp":          ("N", "L", "N", "N", "U", "H", "H", "H"),   # 9.8
    "smb":          ("A", "L", "N", "N", "C", "H", "H", "H"),   # 9.0
    "telnet":       ("N", "L", "N", "N", "U", "H", "H", "H"),   # 9.8
    "ftp":          ("N", "L", "N", "N", "U", "H", "H", "N"),   # 7.5
    "ssl":          ("N", "H", "N", "N", "U", "H", "N", "N"),   # 5.9
    "header":       ("N", "L", "N", "N", "U", "N", "L", "N"),   # 4.3
    "directory":    ("N", "L", "N", "N", "U", "L", "N", "N"),   # 5.3
    "outdated":     ("N", "L", "N", "N", "U", "L", "L", "N"),   # 5.4
    "default":      ("N", "L", "N", "N", "U", "H", "H", "H"),   # 9.8
}

def _cvss31_score(av, ac, pr, ui, s, c, i, a) -> float:
    """
    Approximate CVSSv3.1 base score from vector components.
    Not 100% spec-accurate (avoids the full formula complexity)
    but gives a useful ballpark for reporting.
    """
    AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
    AC = {"L": 0.77, "H": 0.44}
    PR_u = {"N": 0.85, "L": 0.62, "H": 0.27}
    PR_c = {"N": 0.85, "L": 0.68, "H": 0.50}
    UI = {"N": 0.85, "R": 0.62}
    CI = {"H": 0.56, "L": 0.22, "N": 0.00}

    pr_val = PR_c[pr] if s == "C" else PR_u[pr]
    iss = 1 - (1 - CI[c]) * (1 - CI[i]) * (1 - CI[a])
    impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15) if s == "C" \
             else 6.42 * iss
    exploitability = 8.22 * AV[av] * AC[ac] * pr_val * UI[ui]

    if impact <= 0:
        return 0.0

    if s == "U":
        base = min(impact + exploitability, 10)
    else:
        base = min(1.08 * (impact + exploitability), 10)

    # Round up to 1 decimal
    import math
    return math.ceil(base * 10) / 10


def estimate_cvss(title: str, description: str) -> Tuple[float, str]:
    """
    Returns (score, vector_string) for the best-matching profile.
    Falls back to severity-based guess if no keyword matches.
    """
    combined = (title + " " + description).lower()
    best_score = 0.0
    best_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"

    for kw, (av, ac, pr, ui, s, c, i, a) in _CVSS_PROFILES.items():
        if kw in combined:
            score = _cvss31_score(av, ac, pr, ui, s, c, i, a)
            if score > best_score:
                best_score = score
                best_vector = f"CVSS:3.1/AV:{av}/AC:{ac}/PR:{pr}/UI:{ui}/S:{s}/C:{c}/I:{i}/A:{a}"

    if best_score == 0.0:
        best_score = 5.0  # Default medium

    return best_score, best_vector


def cvss_to_severity(score: float) -> str:
    if score == 0:            return "Info"
    if score < 4.0:           return "Low"
    if score < 7.0:           return "Medium"
    if score < 9.0:           return "High"
    return "Critical"


# ── Deduplication ─────────────────────────────────────────────────────────────

def _normalise_title(t: str) -> str:
    """Lowercase, strip punctuation, collapse whitespace."""
    t = t.lower()
    t = re.sub(r"[^\w\s]", " ", t)
    t = re.sub(r"\s+", " ", t).strip()
    return t


def _title_similarity(a: str, b: str) -> float:
    """Jaccard similarity on word sets."""
    wa = set(_normalise_title(a).split())
    wb = set(_normalise_title(b).split())
    if not wa or not wb:
        return 0.0
    return len(wa & wb) / len(wa | wb)


def deduplicate_findings(findings: List[dict], similarity_threshold: float = 0.75) -> List[dict]:
    """
    Remove near-duplicate findings.
    Two findings are duplicates if:
      - Title similarity >= threshold AND same severity, OR
      - Exact same (title_hash + host) pair
    Returns the deduplicated list and a count of removed duplicates.
    """
    seen_hashes = set()
    unique = []
    removed = 0

    for f in findings:
        title = f.get("title", "")
        host = f.get("affected_host") or f.get("host") or ""
        sev = f.get("severity", "")

        # Hash-based exact duplicate check
        fp = hashlib.md5(f"{_normalise_title(title)}|{host}|{sev}".encode()).hexdigest()
        if fp in seen_hashes:
            removed += 1
            continue

        # Fuzzy similarity check against already-accepted findings
        is_dup = False
        for u in unique:
            if u.get("severity") == sev:
                sim = _title_similarity(title, u.get("title", ""))
                u_host = u.get("affected_host") or u.get("host") or ""
                if sim >= similarity_threshold and host == u_host:
                    is_dup = True
                    break

        if is_dup:
            removed += 1
            continue

        seen_hashes.add(fp)
        unique.append(f)

    return unique, removed


# ── Evidence / notes attachment ────────────────────────────────────────────────

def sanitise_html(text: str) -> str:
    """Escape HTML special chars for safe display."""
    return html.escape(str(text or ""))


def markdown_to_html(md: str) -> str:
    """
    Minimal Markdown → HTML converter (no dependencies).
    Handles: **bold**, *italic*, `code`, ```blocks```, headers, bullets, numbered lists.
    """
    lines = md.split("\n")
    out = []
    in_code = False
    in_ul = False
    in_ol = False

    def close_list():
        nonlocal in_ul, in_ol
        if in_ul:
            out.append("</ul>")
            in_ul = False
        if in_ol:
            out.append("</ol>")
            in_ol = False

    for line in lines:
        # Fenced code block
        if line.strip().startswith("```"):
            if in_code:
                out.append("</code></pre>")
                in_code = False
            else:
                close_list()
                out.append('<pre><code>')
                in_code = True
            continue

        if in_code:
            out.append(sanitise_html(line))
            continue

        stripped = line.strip()

        # Headers
        hm = re.match(r"^(#{1,4})\s+(.+)", stripped)
        if hm:
            close_list()
            level = len(hm.group(1))
            out.append(f"<h{level}>{sanitise_html(hm.group(2))}</h{level}>")
            continue

        # Unordered list
        if re.match(r"^[-*+]\s+", stripped):
            if not in_ul:
                close_list()
                out.append("<ul>")
                in_ul = True
            content = re.sub(r"^[-*+]\s+", "", stripped)
            out.append(f"<li>{_inline_md(content)}</li>")
            continue

        # Ordered list
        if re.match(r"^\d+\.\s+", stripped):
            if not in_ol:
                close_list()
                out.append("<ol>")
                in_ol = True
            content = re.sub(r"^\d+\.\s+", "", stripped)
            out.append(f"<li>{_inline_md(content)}</li>")
            continue

        # Empty line → close lists, paragraph break
        if not stripped:
            close_list()
            out.append("<br>")
            continue

        close_list()
        out.append(f"<p>{_inline_md(stripped)}</p>")

    close_list()
    return "\n".join(out)


def _inline_md(text: str) -> str:
    """Process inline Markdown: bold, italic, code, links."""
    text = sanitise_html(text)
    text = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", text)
    text = re.sub(r"\*(.+?)\*", r"<em>\1</em>", text)
    text = re.sub(r"`(.+?)`", r"<code>\1</code>", text)
    text = re.sub(r"\[(.+?)\]\((.+?)\)", r'<a href="\2">\1</a>', text)
    return text


# ── Finding enrichment pipeline ────────────────────────────────────────────────

def enrich_finding(f: dict) -> dict:
    """
    Add CVSS score, normalise severity, generate finding ID fingerprint.
    Mutates and returns the dict.
    """
    # Normalise severity
    f["severity"] = normalise_severity(f.get("severity", "Info"))

    # Add CVSS estimate if not already present
    if not f.get("cvss_score"):
        score, vector = estimate_cvss(f.get("title", ""), f.get("description", ""))
        f["cvss_score"] = score
        f["cvss_vector"] = vector

        # Upgrade severity from CVSS if raw severity was unset or vague
        if f["severity"] == "Info" and score > 3:
            f["severity"] = cvss_to_severity(score)

    # Generate a stable fingerprint for dedup
    title = f.get("title", "")
    host = f.get("affected_host") or f.get("host") or ""
    f["fingerprint"] = hashlib.md5(f"{_normalise_title(title)}|{host}".encode()).hexdigest()[:12]

    return f


def enrich_findings(findings: List[dict]) -> List[dict]:
    return [enrich_finding(f) for f in findings]
