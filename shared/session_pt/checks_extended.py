"""
shared/session_pt/checks_extended.py
─────────────────────────────────────────────────────────────────────────────
Extended session management checks called by the main engine:

  collect_set_cookie_headers   — raw Set-Cookie header collection
  parse_set_cookie_headers     — reliable attribute parsing (not via cookiejar)
  check_cookie_attributes_raw  — flag issues from parsed raw cookies
  check_csp_depth              — deep CSP policy analysis
  check_referrer_policy        — Referrer-Policy header
  check_mixed_content          — HTTP resources on HTTPS pages
  check_autocomplete           — autocomplete=off on password fields
  check_oauth_hints            — OAuth/OIDC related session risks
  check_session_fixation       — SESS-04 with optional cred-based confirmation
  check_password_reset_guidance — SESS-21 guidance for sensitive ops
"""

import re
import ssl
import time
import urllib.request
import urllib.parse
import urllib.error
import http.cookiejar
from typing import List, Dict, Optional, Tuple
from .engine import SessionFinding, HTTPSession, _looks_like_jwt, _entropy


# ── Raw Set-Cookie Parsing ─────────────────────────────────────────────────────

def collect_set_cookie_headers(sess: HTTPSession, path: str) -> List[str]:
    """
    urllib's CookieJar silently drops malformed cookies and normalises attributes,
    hiding real vulnerabilities. We bypass it and read Set-Cookie headers directly.
    """
    raw_headers = []
    try:
        url = (sess.base + path) if not path.startswith("http") else path

        # Build a response handler that captures raw headers before cookie processing
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))
        opener.addheaders = [("User-Agent", "PenReport/SessionPT")]

        req = urllib.request.Request(url)
        try:
            with opener.open(req, timeout=sess.timeout) as resp:
                # http.client response — get_all does not exist; iterate headers
                raw = str(resp.info())
                # Extract all Set-Cookie lines
                for line in raw.split("\n"):
                    if line.lower().startswith("set-cookie:"):
                        raw_headers.append(line[len("set-cookie:"):].strip())
        except urllib.error.HTTPError as e:
            raw = str(e.headers)
            for line in raw.split("\n"):
                if line.lower().startswith("set-cookie:"):
                    raw_headers.append(line[len("set-cookie:"):].strip())
    except Exception:
        pass
    return raw_headers


def parse_set_cookie_headers(headers: List[str]) -> List[Dict]:
    """
    Parse raw Set-Cookie header strings into dicts with boolean flags.
    Returns list of: {name, value, httponly, secure, samesite, domain, path, max_age, expires}
    """
    cookies = []
    for h in headers:
        parts = [p.strip() for p in h.split(";")]
        if not parts:
            continue
        # First part is name=value
        nv = parts[0].split("=", 1)
        name  = nv[0].strip()
        value = nv[1].strip() if len(nv) > 1 else ""

        attrs = {p.lower(): True for p in parts[1:] if "=" not in p}
        kv_attrs = {}
        for p in parts[1:]:
            if "=" in p:
                k, v = p.split("=", 1)
                kv_attrs[k.strip().lower()] = v.strip()

        cookies.append({
            "name":      name,
            "value":     value,
            "httponly":  "httponly" in attrs,
            "secure":    "secure" in attrs,
            "samesite":  kv_attrs.get("samesite", ""),
            "domain":    kv_attrs.get("domain", ""),
            "path":      kv_attrs.get("path", "/"),
            "max_age":   kv_attrs.get("max-age", ""),
            "expires":   kv_attrs.get("expires", ""),
        })
    return cookies


def check_cookie_attributes_raw(cookies: List[Dict], target: str) -> List[SessionFinding]:
    """
    SESS-01/02/12/15 — Cookie attribute analysis from raw Set-Cookie headers.
    This is more reliable than cookiejar-based parsing since it sees the exact
    header the server sends, including malformed or edge-case values.
    """
    findings = []
    if not cookies:
        return findings

    session_re = re.compile(
        r"(sess|session|token|auth|jwt|sid|user|login|remember|csrf|xsrf|"
        r"connect\.sid|phpsessid|jsessionid|asp\.net_sessionid|laravel_session|"
        r"rack\.session|_session|_token|access_token|refresh_token)",
        re.IGNORECASE
    )

    for ck in cookies:
        name     = ck["name"]
        value    = ck["value"]
        is_sess  = bool(session_re.search(name))
        sev_mult = "High" if is_sess else "Medium"

        if not ck["httponly"]:
            findings.append(SessionFinding(
                check_id="SESS-01",
                title=f"Missing HttpOnly on '{name}'",
                severity=sev_mult,
                description=(
                    f"Cookie '{name}' is set without HttpOnly, making it readable by "
                    f"JavaScript. An XSS vulnerability would allow full cookie theft."
                ),
                evidence=f"Set-Cookie: {name}=<value> — HttpOnly absent",
                recommendation=(
                    "Set-Cookie: " + name + "=...; HttpOnly; Secure; SameSite=Strict"
                ),
                wstg="WSTG-SESS-01",
                affected=name,
            ))

        if not ck["secure"]:
            findings.append(SessionFinding(
                check_id="SESS-01",
                title=f"Missing Secure Flag on '{name}'",
                severity=sev_mult,
                description=(
                    f"Cookie '{name}' lacks the Secure flag and will be transmitted over "
                    f"plain HTTP, exposing it to passive network interception."
                ),
                evidence=f"Set-Cookie: {name}=<value> — Secure flag absent",
                recommendation="Add the Secure attribute to all cookies.",
                wstg="WSTG-SESS-01",
                affected=name,
            ))

        ss = ck["samesite"].lower() if ck["samesite"] else ""
        if not ss:
            findings.append(SessionFinding(
                check_id="SESS-01",
                title=f"Missing SameSite on '{name}'",
                severity="Medium",
                description=(
                    f"Cookie '{name}' has no SameSite attribute. Without it the cookie "
                    f"is sent with cross-site requests, enabling CSRF."
                ),
                evidence=f"Set-Cookie: {name}=<value> — SameSite absent",
                recommendation="Add SameSite=Strict or SameSite=Lax.",
                wstg="WSTG-SESS-01",
                affected=name,
            ))
        elif ss == "none" and not ck["secure"]:
            findings.append(SessionFinding(
                check_id="SESS-01",
                title=f"SameSite=None Without Secure on '{name}'",
                severity="High",
                description=(
                    f"Cookie '{name}' sets SameSite=None but not the Secure flag. "
                    f"Modern browsers will reject this cookie entirely, and older ones "
                    f"will transmit it over HTTP."
                ),
                evidence=f"Set-Cookie: {name}=...; SameSite=None (Secure absent)",
                recommendation="SameSite=None requires the Secure flag.",
                wstg="WSTG-SESS-01",
                affected=name,
            ))

        # Domain scope — SESS-15
        domain = ck["domain"]
        if domain.startswith("."):
            parts = domain.lstrip(".").split(".")
            if len(parts) <= 2:
                findings.append(SessionFinding(
                    check_id="SESS-15",
                    title=f"Over-Broad Cookie Domain on '{name}'",
                    severity="Medium",
                    description=(
                        f"Cookie '{name}' has Domain={domain}, shared with all subdomains. "
                        f"A compromised subdomain exposes this cookie."
                    ),
                    evidence=f"Set-Cookie: {name}=...; Domain={domain}",
                    recommendation=(
                        "Omit the Domain attribute to restrict to the exact hostname, "
                        "or specify the full subdomain explicitly."
                    ),
                    wstg="WSTG-SESS-02",
                    affected=name,
                ))

        # Short/weak session token analysis
        if is_sess and value and not _looks_like_jwt(value):
            # Numeric-only: predictable regardless of length (user ID, timestamp)
            if value.isdigit():
                findings.append(SessionFinding(
                    check_id="SESS-06",
                    title=f"Numeric-Only Session Token in '{name}'",
                    severity="High",
                    description=(
                        f"Cookie '{name}' contains a purely numeric value — likely a user ID "
                        f"or timestamp, making it trivially predictable and enumerable by brute force."
                    ),
                    evidence=f"Value: {value[:20]}  Length: {len(value)}",
                    recommendation="Use cryptographically random alphanumeric tokens. In Python: secrets.token_hex(32)",
                    wstg="WSTG-SESS-06",
                    affected=name,
                ))
            # Short non-numeric: insufficient entropy
            elif len(value) < 16:
                findings.append(SessionFinding(
                    check_id="SESS-06",
                    title=f"Very Short Session Token: '{name}' ({len(value)} chars)",
                    severity="High",
                    description=(
                        f"Token in cookie '{name}' is only {len(value)} characters — "
                        f"far below the minimum recommended 128 bits of entropy."
                    ),
                    evidence=f"Value: {value[:20]}  Length: {len(value)}",
                    recommendation="Use secrets.token_hex(32) (Python) or equivalent for 256-bit tokens.",
                    wstg="WSTG-SESS-06",
                    affected=name,
                ))

    return findings


# ── CSP Depth Analysis ─────────────────────────────────────────────────────────

def check_csp_depth(headers: Dict[str, str], target: str) -> List[SessionFinding]:
    """Deep CSP policy analysis — dangerous directives, missing directives."""
    findings = []
    csp = headers.get("content-security-policy", "")
    csp_ro = headers.get("content-security-policy-report-only", "")
    effective = csp or csp_ro
    report_only = not csp and bool(csp_ro)

    if not effective:
        return findings  # handled by check_xss_protection_header

    if report_only:
        findings.append(SessionFinding(
            check_id="SESS-19",
            title="CSP is Report-Only — Not Enforced",
            severity="Medium",
            description=(
                "Content-Security-Policy-Report-Only is set but CSP is not enforced. "
                "The browser reports violations but does not block them. An XSS "
                "attack can still execute and steal session tokens."
            ),
            evidence=f"Content-Security-Policy-Report-Only: {csp_ro[:120]}",
            recommendation=(
                "Promote to enforced CSP: "
                "Content-Security-Policy: (same directives without report-only)"
            ),
            wstg="WSTG-CLNT-01",
            affected=target,
        ))

    directives = {}
    for part in effective.split(";"):
        part = part.strip()
        if " " in part:
            k, v = part.split(" ", 1)
            directives[k.lower()] = v
        elif part:
            directives[part.lower()] = ""

    # Dangerous values
    dangerous_patterns = [
        ("'unsafe-inline'", "script-src", "Critical",
         "Allows inline scripts — negates XSS protection entirely"),
        ("'unsafe-eval'",   "script-src", "High",
         "Allows eval() — enables certain XSS injection chains"),
        ("*",               "script-src", "High",
         "Wildcard script-src allows loading scripts from any origin"),
        ("http:",           "script-src", "High",
         "HTTP scheme in script-src allows MITM script injection"),
    ]
    script_src = directives.get("script-src", directives.get("default-src", ""))
    for pattern, directive, severity, desc in dangerous_patterns:
        if pattern in script_src:
            findings.append(SessionFinding(
                check_id="SESS-19",
                title=f"Dangerous CSP Directive: {directive} contains {pattern}",
                severity=severity,
                description=(
                    f"The {directive} directive includes {pattern}. {desc}. "
                    f"This weakens or eliminates XSS protection, allowing attackers "
                    f"to run scripts that steal session cookies."
                ),
                evidence=f"{directive}: {script_src[:120]}",
                recommendation=(
                    f"Remove {pattern} from {directive}. "
                    f"Use nonces or hashes for inline scripts instead."
                ),
                wstg="WSTG-CLNT-01",
                affected=target,
            ))

    # Missing directives
    if "object-src" not in directives and "default-src" not in directives:
        findings.append(SessionFinding(
            check_id="SESS-19",
            title="CSP Missing object-src Directive",
            severity="Medium",
            description=(
                "No object-src directive means Flash/Java plugins can load arbitrary content, "
                "bypassing other CSP restrictions and potentially stealing session tokens."
            ),
            evidence=f"CSP: {effective[:120]}",
            recommendation="Add: object-src 'none'",
            wstg="WSTG-CLNT-01",
            affected=target,
        ))

    if "base-uri" not in directives:
        findings.append(SessionFinding(
            check_id="SESS-19",
            title="CSP Missing base-uri Directive",
            severity="Low",
            description=(
                "No base-uri directive. An attacker with HTML injection can set "
                "<base href='https://evil.com/'> to hijack relative URL resolution."
            ),
            evidence=f"CSP: {effective[:120]}",
            recommendation="Add: base-uri 'self'",
            wstg="WSTG-CLNT-01",
            affected=target,
        ))

    return findings


# ── Autocomplete Check ─────────────────────────────────────────────────────────

def check_autocomplete(body: str, target: str) -> List[SessionFinding]:
    """
    Check that password and sensitive fields disable browser autocomplete.
    Shared computers leak credentials through autofill.
    """
    findings = []
    # Find password inputs
    pwd_inputs = re.findall(r'<input[^>]+type=["\']?password["\']?[^>]*>', body, re.I)

    for inp in pwd_inputs:
        has_autocomplete_off = re.search(r'autocomplete=["\']?(off|new-password)["\']?', inp, re.I)
        if not has_autocomplete_off:
            findings.append(SessionFinding(
                check_id="SESS-01",
                title="Password Field Missing autocomplete=off",
                severity="Low",
                description=(
                    "A password input field does not have autocomplete=off or "
                    "autocomplete=new-password. On shared computers, browsers may "
                    "cache and auto-fill passwords, exposing credentials to other users."
                ),
                evidence=f"Input: {inp[:120]}",
                recommendation=(
                    "Add autocomplete='off' to all password fields.\n"
                    "For new-password fields use autocomplete='new-password' to "
                    "prevent autofill while still allowing password managers."
                ),
                wstg="WSTG-SESS-01",
                affected=target,
            ))
            break  # One finding per page is enough

    # Check if the login form itself has autocomplete=off
    forms = re.findall(r'<form[^>]*>.*?</form>', body, re.DOTALL | re.I)
    for form in forms:
        if re.search(r'type=["\']?password', form, re.I):
            if not re.search(r'autocomplete=["\']?off', form, re.I):
                findings.append(SessionFinding(
                    check_id="SESS-01",
                    title="Login Form Missing autocomplete=off on Form Element",
                    severity="Low",
                    description=(
                        "The login form does not set autocomplete='off' at the form level. "
                        "Consider also setting it at the individual field level."
                    ),
                    evidence="Login form has no autocomplete=off attribute",
                    recommendation="<form autocomplete='off' ...> or on individual inputs",
                    wstg="WSTG-SESS-01",
                    affected=target,
                ))
            break

    return findings


# ── OAuth / OpenID Hints ───────────────────────────────────────────────────────

def check_oauth_hints(body: str, headers: Dict[str, str], target: str) -> List[SessionFinding]:
    """Detect OAuth/OIDC patterns and flag session-relevant risks."""
    findings = []

    # Detect access_token in fragments (implicit flow — deprecated and insecure)
    if re.search(r'#access_token=', body + target, re.I):
        findings.append(SessionFinding(
            check_id="SESS-10",
            title="OAuth Implicit Flow Detected — access_token in Fragment",
            severity="High",
            description=(
                "An access_token was found in a URL fragment (#access_token=...). "
                "This indicates use of the OAuth 2.0 Implicit Flow, which is deprecated "
                "by RFC 9700. Tokens in fragments are exposed to browser history, "
                "referrer leakage via JS, and open redirect attacks."
            ),
            evidence="Fragment: #access_token=... detected in URL or body",
            recommendation=(
                "Migrate to the OAuth 2.0 Authorization Code Flow with PKCE. "
                "Never use the Implicit Flow for new applications."
            ),
            wstg="WSTG-SESS-10",
            affected=target,
        ))

    # Detect state parameter absence (CSRF in OAuth)
    oauth_links = re.findall(
        r'href=["\']([^"\']*(?:oauth|authorize|auth)[^"\'?]*\?[^"\']*)["\']',
        body, re.I
    )
    for link in oauth_links[:3]:
        if "state=" not in link.lower():
            findings.append(SessionFinding(
                check_id="SESS-05",
                title="OAuth Authorize Link Missing 'state' Parameter",
                severity="High",
                description=(
                    f"An OAuth authorization link is missing the 'state' parameter: {link[:80]}. "
                    f"Without state, the OAuth flow is vulnerable to CSRF — an attacker can "
                    f"trick the user into authorising an attacker-controlled app."
                ),
                evidence=f"Link: {link[:120]}",
                recommendation=(
                    "Always include a random 'state' parameter in OAuth authorization requests. "
                    "Validate it server-side on the redirect callback."
                ),
                wstg="WSTG-SESS-05",
                affected=link[:80],
            ))
            break

    # Well-known OIDC discovery endpoint
    try:
        parsed  = urllib.parse.urlparse(target)
        wk_url  = f"{parsed.scheme}://{parsed.netloc}/.well-known/openid-configuration"
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        req = urllib.request.Request(wk_url)
        opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))
        opener.addheaders = [("User-Agent", "PenReport/SessionPT")]
        with opener.open(req, timeout=5) as resp:
            if resp.status == 200:
                import json
                cfg = json.loads(resp.read(16384))
                # Check if PKCE is supported
                if "code_challenge_methods_supported" not in cfg:
                    findings.append(SessionFinding(
                        check_id="SESS-10",
                        title="OIDC Provider Does Not Advertise PKCE Support",
                        severity="Medium",
                        description=(
                            "The OpenID Connect discovery document at "
                            f"{wk_url} does not list code_challenge_methods_supported. "
                            "PKCE (RFC 7636) is required for public clients to prevent "
                            "authorization code interception attacks."
                        ),
                        evidence=f"OIDC config found at {wk_url}",
                        recommendation="Ensure your OIDC provider supports and enforces PKCE.",
                        wstg="WSTG-SESS-10",
                        affected=wk_url,
                    ))
    except Exception:
        pass

    return findings


# ── Session Fixation ───────────────────────────────────────────────────────────

def check_session_fixation(sess: HTTPSession, target: str,
                            login_path: str = "/login",
                            credentials: Optional[Dict] = None) -> List[SessionFinding]:
    """
    SESS-04 — Session fixation.
    With credentials: actually tests pre/post-login token change.
    Without: heuristic pre/post login-page load comparison.
    """
    findings = []
    try:
        fresh = HTTPSession(target, timeout=sess.timeout)
        fresh.get("/")
        before = {c.name: c.value for c in fresh.cookies()
                  if re.search(r"sess|session|sid|token|auth", c.name, re.I)}

        if credentials:
            # Attempt login with supplied credentials
            try:
                fresh.post(login_path, credentials)
                after = {c.name: c.value for c in fresh.cookies()
                         if re.search(r"sess|session|sid|token|auth", c.name, re.I)}
                unchanged = {k for k in before if after.get(k) == before.get(k)}
                new_tokens = set(after) - set(before)

                if unchanged and not new_tokens:
                    findings.append(SessionFinding(
                        check_id="SESS-04",
                        title="Session Fixation Confirmed — Token Unchanged After Login",
                        severity="Critical",
                        description=(
                            f"After successful authentication, session token(s) {unchanged} "
                            f"were NOT regenerated. An attacker who plants a known token value "
                            f"before authentication can hijack the session after login."
                        ),
                        evidence=(
                            f"Token before login: {list(before.values())[0][:20]}…\n"
                            f"Token after login:  same value — CONFIRMED FIXATION"
                        ),
                        recommendation=(
                            "Call session_regenerate_id(delete_old_session=true) immediately "
                            "after successful authentication. This is a Critical vulnerability."
                        ),
                        wstg="WSTG-SESS-03",
                        affected=login_path,
                    ))
                    return findings
                else:
                    findings.append(SessionFinding(
                        check_id="SESS-04",
                        title="Session Token Regenerated After Login (Good)",
                        severity="Info",
                        description=(
                            f"New token(s) {new_tokens} were issued after login. "
                            f"Session fixation is NOT confirmed."
                        ),
                        evidence=f"New tokens: {new_tokens}",
                        recommendation="Continue monitoring for token regeneration after role changes.",
                        wstg="WSTG-SESS-03",
                        affected=login_path,
                    ))
                    return findings
            except Exception:
                pass

        # Unauthenticated heuristic
        fresh.get(login_path)
        after = {c.name: c.value for c in fresh.cookies()
                 if re.search(r"sess|session|sid|token|auth", c.name, re.I)}
        unchanged = {k for k in before if after.get(k) == before.get(k)}
        new_tokens = set(after) - set(before)

        if before and not new_tokens and unchanged:
            findings.append(SessionFinding(
                check_id="SESS-04",
                title="Possible Session Fixation — Token Not Renewed at Login Page",
                severity="Medium",
                description=(
                    f"Token(s) {unchanged} unchanged between homepage and login page. "
                    f"Provide credentials in the web UI for confirmed testing."
                ),
                evidence=(
                    f"Token at /: {list(before.values())[0][:20]}…\n"
                    f"Token at login page: same value"
                ),
                recommendation="Regenerate the session token on every privilege change.",
                wstg="WSTG-SESS-03",
                affected=login_path,
            ))
        elif before and new_tokens:
            findings.append(SessionFinding(
                check_id="SESS-04",
                title="Token Regenerated at Login Page (Good)",
                severity="Info",
                description=f"New token(s) {new_tokens} issued at the login page.",
                evidence=f"New tokens: {new_tokens}",
                recommendation="Also verify regeneration after POST login succeeds.",
                wstg="WSTG-SESS-03",
                affected=login_path,
            ))
    except Exception:
        pass

    findings.append(SessionFinding(
        check_id="SESS-04",
        title="Session Fixation — Manual/Authenticated Test Needed",
        severity="Info",
        description=(
            "Provide login credentials in the Session PT form to run a confirmed fixation test.\n"
            "Manual steps:\n"
            "  1. Note pre-auth session cookie value\n"
            "  2. Log in via browser\n"
            "  3. Confirm token changed — if same → Critical fixation"
        ),
        recommendation="session_regenerate_id(delete_old_session=true) after login.",
        wstg="WSTG-SESS-03",
        affected=target,
        evidence="Manual verification recommended for full confidence",
    ))
    return findings


# ── Password Reset / Sensitive Ops ────────────────────────────────────────────

def check_password_reset_guidance(body: str, target: str) -> List[SessionFinding]:
    """SESS-21 — Detect password reset / change forms and give guidance."""
    findings = []
    sensitive = re.findall(
        r'href=["\']([^"\']*(?:password|reset|change.pass|2fa|mfa|security|deactivate)[^"\']*)["\']',
        body, re.IGNORECASE
    )
    if sensitive:
        sample = list(set(sensitive))[:5]
        findings.append(SessionFinding(
            check_id="SESS-21",
            title="Sensitive Operation Paths Found — Verify Session Invalidation",
            severity="Info",
            description=(
                f"Found {len(sensitive)} sensitive operation endpoint(s).\n"
                f"After each of these operations, ALL existing sessions for the affected "
                f"user must be invalidated server-side (not just the current one).\n\n"
                f"Paths found:\n" + "\n".join(f"  {p}" for p in sample)
            ),
            evidence=f"Paths: {sample}",
            recommendation=(
                "After password change, reset, or 2FA configuration:\n"
                "  1. Invalidate ALL sessions for that user in the session store\n"
                "  2. Issue a new session token for the current request\n"
                "  3. Send a security notification email to the user"
            ),
            wstg="WSTG-SESS-09",
            affected=target,
        ))
    return findings


# ── Referrer-Policy (exported for engine) ─────────────────────────────────────

def check_referrer_policy(headers: Dict[str, str], target: str) -> List[SessionFinding]:
    findings = []
    rp = headers.get("referrer-policy", "").lower().strip()
    if not rp:
        findings.append(SessionFinding(
            check_id="SESS-18",
            title="Missing Referrer-Policy Header",
            severity="Low",
            description=(
                "No Referrer-Policy set. Browsers default to sending the full URL "
                "as a Referer to third parties, leaking any session tokens or user IDs "
                "that appear in URLs."
            ),
            evidence="Referrer-Policy: (absent)",
            recommendation="Referrer-Policy: strict-origin-when-cross-origin",
            wstg="WSTG-SESS-03",
            affected=target,
        ))
    elif rp in ("unsafe-url", "no-referrer-when-downgrade"):
        findings.append(SessionFinding(
            check_id="SESS-18",
            title=f"Permissive Referrer-Policy: {rp}",
            severity="Low",
            description=(
                f"Referrer-Policy '{rp}' sends full URLs cross-origin, "
                f"leaking session-related parameters to third-party services."
            ),
            evidence=f"Referrer-Policy: {rp}",
            recommendation="Referrer-Policy: strict-origin-when-cross-origin",
            wstg="WSTG-SESS-03",
            affected=target,
        ))
    else:
        findings.append(SessionFinding(
            check_id="SESS-18",
            title=f"Referrer-Policy: {rp}",
            severity="Info",
            description=f"Referrer-Policy is configured appropriately as '{rp}'.",
            evidence=f"Referrer-Policy: {rp}",
            recommendation="No action required.",
            wstg="WSTG-SESS-03",
            affected=target,
        ))
    return findings


# ── Mixed Content (exported for engine) ───────────────────────────────────────

def check_mixed_content(body: str, target: str,
                         headers: Optional[Dict[str, str]] = None) -> List[SessionFinding]:
    findings = []
    headers = headers or {}
    parsed  = urllib.parse.urlparse(target)
    if parsed.scheme != "https":
        return findings

    mixed = re.findall(
        r'(?:src|href|action|data-src)\s*=\s*["\']?(http://[^\s"\'<>]+)',
        body, re.IGNORECASE
    )
    real_mixed = [m for m in mixed
                  if not m.startswith(target.replace("https://", "http://"))]

    if real_mixed:
        findings.append(SessionFinding(
            check_id="SESS-17",
            title=f"Mixed Content — {len(real_mixed)} HTTP Resource(s) on HTTPS Page",
            severity="Medium",
            description=(
                f"The HTTPS page loads {len(real_mixed)} resource(s) over plain HTTP. "
                f"A MITM attacker can inject malicious content into these requests, "
                f"including session-stealing scripts."
            ),
            evidence="HTTP resources:\n" + "\n".join(f"  {m}" for m in real_mixed[:5]),
            recommendation=(
                "Serve all resources over HTTPS. "
                "Add to CSP: upgrade-insecure-requests"
            ),
            wstg="WSTG-CRYP-01",
            affected=target,
        ))

    csp = headers.get("content-security-policy", "")
    if "upgrade-insecure-requests" not in csp.lower():
        findings.append(SessionFinding(
            check_id="SESS-17",
            title="CSP Missing upgrade-insecure-requests",
            severity="Low",
            description="CSP lacks upgrade-insecure-requests, which would force HTTP sub-resources to HTTPS.",
            evidence=f"CSP: {csp[:120] or '(absent)'}",
            recommendation="Content-Security-Policy: upgrade-insecure-requests",
            wstg="WSTG-CRYP-01",
            affected=target,
        ))
    return findings
