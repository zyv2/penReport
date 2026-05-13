"""
shared/scoring.py — Multi-factor Risk Scoring Engine
═══════════════════════════════════════════════════════════════════════════════

Every finding receives a Risk Score (0.0 – 10.0) made up of four transparent
sub-scores, each weighted and explained so the pentester knows exactly why a
finding scored the way it did.

Sub-scores
──────────
  cvss_base        (0–10)  CVSSv3.1 base score — technical severity
  exploitability   (0–10)  How easy is this to exploit right now?
  business_impact  (0–10)  Potential damage to the organisation
  exposure         (0–10)  How reachable/exposed is the affected asset?

Final formula
─────────────
  risk_score = round(
      cvss_base      * 0.35 +
      exploitability * 0.25 +
      business_impact* 0.25 +
      exposure       * 0.15
  , 1)

All sub-scores and their rationale strings are stored on the finding so
they show in the UI and in reports.  The pentester can override the final
score at any time; the override and a reason are stored separately so the
original computed score is preserved for auditing.
"""

from __future__ import annotations
import re
import math
from typing import Dict, Tuple, Optional


# ── Sub-score: Exploitability ──────────────────────────────────────────────────

# Maps keywords → (score, rationale)
_EXPLOIT_RULES: list[Tuple[str, float, str]] = [
    # Critical / trivially exploitable
    ("metasploit",          9.5, "Public Metasploit module exists — one-command exploitation"),
    ("public exploit",      9.0, "Public exploit code is available"),
    ("exploit available",   9.0, "Exploit code is publicly available"),
    ("poc",                 8.5, "Proof-of-concept code exists"),
    ("actively exploited",  9.8, "Actively exploited in the wild (CISA KEV)"),
    ("0day",                9.5, "Zero-day — no vendor patch available"),
    ("zero-day",            9.5, "Zero-day — no vendor patch available"),
    ("alg:none",            9.5, "JWT alg:none — trivially forged without any tooling"),
    ("algorithm confusion",  9.0, "JWT algorithm confusion — well-documented attack with tools"),
    ("default credential",  9.0, "Default credentials — no exploitation skill required"),
    ("default password",    9.0, "Default password — trivially guessable"),
    ("anonymous",           8.5, "Accessible anonymously — no credentials required"),
    ("no authentication",   8.5, "Endpoint requires no authentication"),
    ("unauthenticated",     8.5, "Unauthenticated access — requires no login"),

    # High exploitability
    ("sql injection",       8.0, "SQL injection — well-understood, many automated tools"),
    ("rce",                 8.5, "Remote Code Execution — high skill but severe impact"),
    ("remote code",         8.5, "Remote Code Execution vector"),
    ("xxe",                 7.5, "XXE — tooling available, moderate skill required"),
    ("ssrf",                7.5, "SSRF — tooling available, moderate skill required"),
    ("deserialization",     7.5, "Insecure deserialization — tools exist, needs payload crafting"),
    ("upload",              7.0, "File upload — moderate skill, needs specific file type bypass"),
    ("path traversal",      7.0, "Path traversal — low skill, tools readily available"),
    ("directory traversal", 7.0, "Directory traversal — trivial with curl or browser"),
    ("ldap injection",      7.0, "LDAP injection — moderate skill required"),
    ("xss",                 6.5, "XSS — low/medium skill, many automated scanners"),
    ("csrf",                6.0, "CSRF — requires user interaction, moderate skill"),
    ("open redirect",       6.0, "Open redirect — low skill, useful for phishing"),
    ("idor",                6.5, "IDOR — manual enumeration, low/medium skill"),
    ("broken access",       6.5, "Broken access control — manual testing required"),

    # Medium exploitability
    ("weak password",       6.0, "Weak password policy — brute-force with wordlists"),
    ("brute force",         6.0, "Brute-forceable — automated tools available"),
    ("session fixation",    5.5, "Session fixation — requires social engineering component"),
    ("clickjacking",        5.0, "Clickjacking — requires convincing user to visit attacker page"),
    ("cors",                5.5, "CORS misconfiguration — requires cross-origin request setup"),
    ("mixed content",       4.5, "Mixed content — requires network-level MITM position"),
    ("ssl",                 4.5, "TLS/SSL issue — requires MITM or client configuration"),
    ("tls",                 4.5, "TLS issue — requires network position"),

    # Low exploitability
    ("missing header",      3.5, "Missing security header — exploitation requires another vuln"),
    ("information disclosure",3.5,"Information disclosure — aids further attacks, not direct RCE"),
    ("version disclosure",  3.0, "Version disclosure — low direct risk, aids reconnaissance"),
    ("directory listing",   3.5, "Directory listing — low skill but may expose sensitive files"),
    ("cache",               3.0, "Cache-control issue — requires shared computer scenario"),
    ("autocomplete",        2.5, "Autocomplete — requires physical access to device"),
]

def score_exploitability(title: str, description: str,
                         tool: str = "") -> Tuple[float, str]:
    """Return (score 0–10, rationale string)."""
    combined = (title + " " + description).lower()
    best_score = 0.0
    best_rationale = "No specific exploitability pattern matched"

    for keyword, score, rationale in _EXPLOIT_RULES:
        if keyword in combined and score > best_score:
            best_score = score
            best_rationale = rationale

    # Tool-based boost: if jwt_tool flagged it, it has confirmed tooling
    if best_score == 0.0:
        if tool in ("jwt_tool", "session_pt"):
            best_score = 5.0
            best_rationale = "Found by automated scanner — tooling confirmed"
        else:
            best_score = 4.0
            best_rationale = "No specific pattern — assume moderate effort required"

    return round(best_score, 1), best_rationale


# ── Sub-score: Business Impact ────────────────────────────────────────────────

_IMPACT_RULES: list[Tuple[str, float, str]] = [
    # Data breach / critical operations
    ("database",        9.0,  "Database access — full data breach potential"),
    ("sql injection",   9.0,  "SQL injection — complete database compromise possible"),
    ("rce",             9.5,  "RCE — full server takeover, lateral movement, data theft"),
    ("remote code",     9.5,  "Remote code execution — complete system compromise"),
    ("admin",           8.5,  "Admin access — full application control"),
    ("administrator",   8.5,  "Administrator privilege compromise"),
    ("root",            9.0,  "Root access — complete host compromise"),
    ("credential",      8.0,  "Credential exposure — account takeover at scale"),
    ("password",        8.0,  "Password compromise — full account takeover"),
    ("private key",     9.0,  "Private key exposure — cryptographic compromise"),
    ("backup",          8.5,  "Backup file exposure — full application data at risk"),
    ("config",          7.5,  "Configuration exposure — secrets, credentials, architecture"),
    ("source code",     8.0,  "Source code exposure — full application logic revealed"),

    # Auth / session compromise
    ("authentication",  7.5,  "Authentication bypass — unauthorised access to accounts"),
    ("session",         7.0,  "Session compromise — account takeover for affected users"),
    ("jwt",             7.5,  "JWT compromise — forged identity for any user"),
    ("csrf",            7.0,  "CSRF — unauthorised state-changing actions on behalf of user"),
    ("account takeover",8.5,  "Account takeover — full user account compromise"),
    ("privilege",       8.0,  "Privilege escalation — expanded attacker capability"),

    # Data exposure
    ("pii",             7.5,  "PII exposure — regulatory and reputational risk (GDPR/HIPAA)"),
    ("personal data",   7.5,  "Personal data exposure — compliance and legal risk"),
    ("credit card",     9.0,  "Payment card data — PCI-DSS scope, severe financial liability"),
    ("health",          8.0,  "Health data — HIPAA scope, severe regulatory risk"),
    ("ssn",             8.5,  "SSN/national ID — identity theft risk"),
    ("email",           5.5,  "Email addresses — phishing and spam enablement"),
    ("disclosure",      5.0,  "Information disclosure — depends on sensitivity of data"),

    # Availability / infrastructure
    ("dos",             6.5,  "Denial of service — service availability impact"),
    ("crash",           6.0,  "Application crash — availability impact"),
    ("memory",          7.0,  "Memory corruption — potential RCE or crash"),
    ("injection",       7.5,  "Injection — depends on context, potentially critical"),

    # Lower impact
    ("xss",             6.0,  "XSS — session theft, phishing, defacement"),
    ("open redirect",   4.5,  "Open redirect — phishing enablement"),
    ("clickjacking",    5.0,  "Clickjacking — unwanted user actions"),
    ("cors",            5.5,  "CORS — cross-origin data leakage"),
    ("ssl",             5.0,  "TLS issue — data in transit risk"),
    ("header",          3.5,  "Missing header — defence-in-depth gap"),
    ("cache",           3.0,  "Caching issue — data exposure on shared devices"),
    ("directory",       4.0,  "Directory listing — internal structure revealed"),
    ("version",         2.5,  "Version disclosure — reconnaissance value only"),
]

def score_business_impact(title: str, description: str,
                           severity: str = "") -> Tuple[float, str]:
    """Return (score 0–10, rationale string)."""
    combined = (title + " " + description).lower()
    best = 0.0
    rationale = "No specific impact pattern matched"

    for kw, sc, rat in _IMPACT_RULES:
        if kw in combined and sc > best:
            best = sc
            rationale = rat

    if best == 0.0:
        # Fall back to severity
        fallback = {"Critical": 8.5, "High": 7.0,
                    "Medium": 5.0, "Low": 3.0, "Info": 1.5}
        best = fallback.get(severity, 4.0)
        rationale = f"Based on severity rating ({severity}) — no specific impact pattern matched"

    return round(best, 1), rationale


# ── Sub-score: Exposure ────────────────────────────────────────────────────────

def score_exposure(affected_host: str, affected_url: str,
                   tool: str = "",
                   description: str = "") -> Tuple[float, str]:
    """
    Return (score 0–10, rationale string).
    Estimates how reachable the affected asset is.
    """
    host = (affected_host or affected_url or "").lower()
    desc = description.lower()

    # Internet-facing signals
    if any(x in host for x in ["443", "80", "https://", "http://", ".com", ".io",
                                 ".net", ".org", ".co.", "app.", "api.", "www."]):
        return 9.0, "Internet-facing asset — publicly accessible"

    if "internet" in desc or "public" in desc or "external" in desc:
        return 9.0, "Described as internet-facing or publicly accessible"

    # Internal but network-accessible
    if re.search(r"\b(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.)", host):
        if any(x in desc for x in ["vpn", "internal", "intranet", "corporate"]):
            return 5.0, "Internal network asset — requires VPN or network access"
        return 6.5, "Internal/private IP — accessible within network perimeter"

    if "localhost" in host or "127.0.0" in host:
        return 2.0, "Localhost only — requires local access to exploit"

    # Port-based signals
    if re.search(r":(22|21|23|25|110|143|3306|5432|27017|6379)\b", host + desc):
        return 7.0, "Standard service port — likely network-accessible"

    if re.search(r":(8080|8443|3000|4000|5000|8000|9000)\b", host + desc):
        return 7.5, "Development/API port — often internet-accessible in cloud deployments"

    # Tool-based signals: session_pt and nikto scan web apps (internet-likely)
    if tool in ("nikto", "wapiti", "w3af", "session_pt"):
        return 8.0, "Web application finding — assumed internet-facing"

    if tool == "nmap":
        return 6.0, "Network scan finding — exposure depends on firewall rules"

    if tool == "jwt_tool":
        return 7.5, "API/web application — typically internet-accessible"

    return 5.0, "Exposure unknown — manual assessment required"


# ── Main scoring function ──────────────────────────────────────────────────────

def compute_risk_score(finding: dict) -> dict:
    """
    Compute a full risk score breakdown for a finding dict.

    Returns the finding dict enriched with:
      risk_score          float  0.0–10.0  (weighted composite)
      risk_label          str    "Critical" / "High" / "Medium" / "Low" / "Info"
      risk_color          str    hex colour for the score
      score_breakdown     dict   {
          cvss_base:          {score, rationale, weight}
          exploitability:     {score, rationale, weight}
          business_impact:    {score, rationale, weight}
          exposure:           {score, rationale, weight}
      }
      score_override      float | None   pentester's manual override
      score_override_note str            reason for override
    """
    # Don't recompute if already overridden
    if finding.get("score_override") is not None:
        finding["risk_score"] = finding["score_override"]
        finding["risk_label"] = _risk_label(finding["risk_score"])
        finding["risk_color"] = _risk_color(finding["risk_score"])
        return finding

    title       = finding.get("title", "")
    description = finding.get("description", "")
    severity    = finding.get("severity", "Info")
    tool        = finding.get("tool", "")
    host        = finding.get("affected_host", "") or finding.get("host", "") or ""
    url         = finding.get("affected_url", "") or finding.get("url", "") or ""

    # ── 1. CVSS base ──────────────────────────────────────────────────────────
    cvss_score  = finding.get("cvss_score", 0.0) or 0.0
    cvss_vector = finding.get("cvss_vector", "")
    if not cvss_score:
        from shared.utils import estimate_cvss
        cvss_score, cvss_vector = estimate_cvss(title, description)
        finding["cvss_score"]  = cvss_score
        finding["cvss_vector"] = cvss_vector
    cvss_rationale = (
        f"CVSSv3.1 base score estimated from vulnerability type. "
        f"Vector: {cvss_vector}" if cvss_vector else
        f"CVSSv3.1 base score {cvss_score}"
    )

    # ── 2. Exploitability ─────────────────────────────────────────────────────
    exploit_score, exploit_rationale = score_exploitability(title, description, tool)

    # ── 3. Business impact ────────────────────────────────────────────────────
    impact_score, impact_rationale = score_business_impact(title, description, severity)

    # ── 4. Exposure ───────────────────────────────────────────────────────────
    exposure_score, exposure_rationale = score_exposure(host, url, tool, description)

    # ── Weighted composite ────────────────────────────────────────────────────
    weights = {
        "cvss_base":       0.35,
        "exploitability":  0.25,
        "business_impact": 0.25,
        "exposure":        0.15,
    }
    raw = (
        cvss_score    * weights["cvss_base"]       +
        exploit_score * weights["exploitability"]  +
        impact_score  * weights["business_impact"] +
        exposure_score* weights["exposure"]
    )
    risk_score = round(min(max(raw, 0.0), 10.0), 1)

    finding["risk_score"] = risk_score
    finding["risk_label"] = _risk_label(risk_score)
    finding["risk_color"] = _risk_color(risk_score)
    finding["score_breakdown"] = {
        "cvss_base": {
            "score":     round(cvss_score, 1),
            "rationale": cvss_rationale,
            "weight":    weights["cvss_base"],
            "weighted":  round(cvss_score * weights["cvss_base"], 2),
        },
        "exploitability": {
            "score":     exploit_score,
            "rationale": exploit_rationale,
            "weight":    weights["exploitability"],
            "weighted":  round(exploit_score * weights["exploitability"], 2),
        },
        "business_impact": {
            "score":     impact_score,
            "rationale": impact_rationale,
            "weight":    weights["business_impact"],
            "weighted":  round(impact_score * weights["business_impact"], 2),
        },
        "exposure": {
            "score":     exposure_score,
            "rationale": exposure_rationale,
            "weight":    weights["exposure"],
            "weighted":  round(exposure_score * weights["exposure"], 2),
        },
    }
    finding.setdefault("score_override", None)
    finding.setdefault("score_override_note", "")

    return finding


def _risk_label(score: float) -> str:
    if score >= 9.0: return "Critical"
    if score >= 7.0: return "High"
    if score >= 4.0: return "Medium"
    if score >= 0.1: return "Low"
    return "Info"


def _risk_color(score: float) -> str:
    if score >= 9.0: return "#7B0000"
    if score >= 7.0: return "#C0392B"
    if score >= 4.0: return "#E67E22"
    if score >= 0.1: return "#27AE60"
    return "#2980B9"


def score_gauge_svg(score: float, size: int = 80) -> str:
    """
    Generate an inline SVG semicircle gauge for a risk score.
    score: 0.0 – 10.0
    Returns raw SVG string.
    """
    color   = _risk_color(score)
    label   = _risk_label(score)
    pct     = score / 10.0
    # Semicircle: from 180° to 0° (left to right)
    r       = size * 0.38
    cx      = size / 2
    cy      = size * 0.56
    stroke  = size * 0.10
    circ    = math.pi * r          # half circumference
    filled  = pct * circ
    gap     = circ - filled

    # SVG arc: start at 180deg, sweep clockwise
    def polar(angle_deg, radius):
        a = math.radians(angle_deg)
        return cx + radius * math.cos(a), cy - radius * math.sin(a)

    sx, sy = polar(180, r)
    ex, ey = polar(0,   r)

    return f"""<svg width="{size}" height="{int(size*0.65)}" viewBox="0 0 {size} {int(size*0.65)}" xmlns="http://www.w3.org/2000/svg">
  <!-- track -->
  <path d="M {sx:.1f} {sy:.1f} A {r:.1f} {r:.1f} 0 0 1 {ex:.1f} {ey:.1f}"
        fill="none" stroke="#e0e0e0" stroke-width="{stroke:.1f}" stroke-linecap="round"/>
  <!-- filled arc -->
  <path d="M {sx:.1f} {sy:.1f} A {r:.1f} {r:.1f} 0 0 1 {ex:.1f} {ey:.1f}"
        fill="none" stroke="{color}" stroke-width="{stroke:.1f}" stroke-linecap="round"
        stroke-dasharray="{filled:.1f} {gap:.1f}"
        stroke-dashoffset="0"/>
  <!-- score text -->
  <text x="{cx}" y="{cy + 4}" text-anchor="middle"
        font-size="{int(size*0.22)}" font-weight="700" fill="{color}"
        font-family="IBM Plex Mono, Space Mono, monospace">{score:.1f}</text>
  <text x="{cx}" y="{cy + int(size*0.16)}" text-anchor="middle"
        font-size="{int(size*0.10)}" fill="#888"
        font-family="IBM Plex Sans, sans-serif">{label.upper()}</text>
</svg>"""


def batch_score_findings(findings: list[dict]) -> list[dict]:
    """Score every finding in a list. Safe to call multiple times (idempotent)."""
    return [compute_risk_score(f) for f in findings]
