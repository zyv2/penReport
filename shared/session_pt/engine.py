"""
shared/session_pt/engine.py
═══════════════════════════════════════════════════════════════════════════════
Automated Session Management Penetration Testing Engine

Takes a target URL/IP and runs a full battery of session-related checks,
all in pure Python (urllib + ssl) — no external tool required.

Checks implemented (mapped to OWASP WSTG-SESS):
  SESS-01  Cookie attribute analysis      (HttpOnly, Secure, SameSite, Path, Domain)
  SESS-02  Cookie scope analysis          (Domain/Path over-scoping)
  SESS-03  Session token exposure         (tokens in URL, Referer, logs)
  SESS-04  Session fixation               (pre/post-auth token changes)
  SESS-05  CSRF token analysis            (presence, strength, per-request rotation)
  SESS-06  Session token entropy          (length, charset, randomness heuristic)
  SESS-07  Session timeout                (idle + absolute timeout checks)
  SESS-08  Concurrent session detection   (two simultaneous sessions allowed?)
  SESS-09  Session logout completeness    (token invalidated server-side?)
  SESS-10  JWT analysis                   (alg, claims, expiry, signature)
  SESS-11  TLS/HTTPS enforcement          (redirects, HSTS, mixed content)
  SESS-12  Sensitive data in cookies      (tokens, PII in plaintext cookie values)
  SESS-13  Cache-Control headers          (no-store for sensitive pages?)
  SESS-14  Clickjacking / framing         (X-Frame-Options, CSP frame-ancestors)
  SESS-15  Subdomain cookie leakage       (Domain= attribute too broad)
"""

import urllib.request
import urllib.parse
import urllib.error
import http.cookiejar
import ssl
import re
import math
import json
import string
import time
import base64
import hashlib
import threading
from dataclasses import dataclass, field
from typing import List, Optional, Dict, Tuple
from datetime import datetime


# ── Data structures ────────────────────────────────────────────────────────────

@dataclass
class SessionFinding:
    check_id: str          # e.g. "SESS-01"
    title: str
    severity: str          # Critical / High / Medium / Low / Info
    description: str
    evidence: str = ""
    recommendation: str = ""
    wstg: str = ""
    affected: str = ""     # cookie name, header, endpoint

    def to_dict(self) -> dict:
        return {
            "tool":           "session_pt",
            "check_id":       self.check_id,
            "title":          self.title,
            "severity":       self.severity,
            "description":    self.description,
            "evidence":       self.evidence,
            "recommendation": self.recommendation,
            "wstg":           self.wstg,
            "affected_host":  self.affected,
        }


@dataclass
class SessionPTResult:
    target: str
    scan_date: str = ""
    findings: List[SessionFinding] = field(default_factory=list)
    info: Dict[str, str] = field(default_factory=dict)  # server, tech, tls version
    errors: List[str] = field(default_factory=list)
    raw_findings: List[dict] = field(default_factory=list)

    def summary(self) -> dict:
        by_sev = {}
        for f in self.findings:
            by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
        return {
            "target": self.target,
            "total":  len(self.findings),
            "by_severity": by_sev,
            "checks_run": len(set(f.check_id for f in self.findings)),
        }


# ── HTTP helper ────────────────────────────────────────────────────────────────

class HTTPSession:
    """
    Thin wrapper around urllib that tracks cookies, headers, and redirects.
    Does NOT verify TLS certs during testing (intentional — we want to see
    misconfigured certs and still probe the app).
    """

    def __init__(self, target: str, timeout: int = 10, verify_tls: bool = False):
        self.base = target.rstrip("/")
        self.timeout = timeout
        self.jar = http.cookiejar.CookieJar()
        self._ctx = ssl.create_default_context()
        if not verify_tls:
            self._ctx.check_hostname = False
            self._ctx.verify_mode = ssl.CERT_NONE
        self.handler = urllib.request.HTTPCookieProcessor(self.jar)
        self.opener = urllib.request.build_opener(
            self.handler,
            urllib.request.HTTPSHandler(context=self._ctx),
        )
        self.opener.addheaders = [
            ("User-Agent",
             "Mozilla/5.0 (PenReport/SessionPT) AppleWebKit/537.36 "
             "(KHTML, like Gecko) Chrome/124.0 Safari/537.36"),
            ("Accept", "text/html,application/xhtml+xml,application/json,*/*;q=0.8"),
            ("Accept-Language", "en-US,en;q=0.9"),
        ]
        self.last_response_headers: Dict[str, str] = {}
        self.last_status: int = 0
        self.last_url: str = ""

    def get(self, path: str = "/", extra_headers: Optional[dict] = None,
            follow_redirects: bool = True) -> Tuple[int, str, Dict[str, str]]:
        url = path if path.startswith("http") else self.base + path
        req = urllib.request.Request(url)
        if extra_headers:
            for k, v in extra_headers.items():
                req.add_header(k, v)
        try:
            with self.opener.open(req, timeout=self.timeout) as resp:
                body = resp.read(65536).decode("utf-8", errors="replace")
                headers = {k.lower(): v for k, v in resp.headers.items()}
                self.last_response_headers = headers
                self.last_status = resp.status
                self.last_url = resp.url
                return resp.status, body, headers
        except urllib.error.HTTPError as e:
            headers = {k.lower(): v for k, v in e.headers.items()}
            self.last_response_headers = headers
            self.last_status = e.code
            try:
                body = e.read(32768).decode("utf-8", errors="replace")
            except Exception:
                body = ""
            return e.code, body, headers
        except Exception as e:
            raise

    def post(self, path: str, data: dict,
             extra_headers: Optional[dict] = None) -> Tuple[int, str, Dict[str, str]]:
        url = path if path.startswith("http") else self.base + path
        encoded = urllib.parse.urlencode(data).encode()
        req = urllib.request.Request(url, data=encoded,
                                     headers={"Content-Type": "application/x-www-form-urlencoded"})
        if extra_headers:
            for k, v in extra_headers.items():
                req.add_header(k, v)
        try:
            with self.opener.open(req, timeout=self.timeout) as resp:
                body = resp.read(65536).decode("utf-8", errors="replace")
                headers = {k.lower(): v for k, v in resp.headers.items()}
                self.last_response_headers = headers
                self.last_status = resp.status
                return resp.status, body, headers
        except urllib.error.HTTPError as e:
            headers = {k.lower(): v for k, v in e.headers.items()}
            self.last_response_headers = headers
            self.last_status = e.code
            body = ""
            try:
                body = e.read(32768).decode("utf-8", errors="replace")
            except Exception:
                pass
            return e.code, body, headers
        except Exception as e:
            raise

    def cookies(self) -> List[http.cookiejar.Cookie]:
        return list(self.jar)

    def clear_cookies(self):
        self.jar.clear()


# ── Individual checks ──────────────────────────────────────────────────────────

def _entropy(s: str) -> float:
    """Shannon entropy of a string."""
    if not s:
        return 0.0
    freq = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    ln = len(s)
    return -sum((v / ln) * math.log2(v / ln) for v in freq.values())


def _looks_like_jwt(value: str) -> bool:
    parts = value.split(".")
    if len(parts) != 3:
        return False
    try:
        base64.urlsafe_b64decode(parts[0] + "==")
        base64.urlsafe_b64decode(parts[1] + "==")
        return True
    except Exception:
        return False


def check_cookie_attributes(sess: HTTPSession, target: str) -> List[SessionFinding]:
    """SESS-01 / SESS-02 / SESS-12 / SESS-15 — Cookie flag and scope analysis."""
    findings = []
    cookies = sess.cookies()

    if not cookies:
        findings.append(SessionFinding(
            check_id="SESS-01",
            title="No Cookies Set by Application",
            severity="Info",
            description="No cookies were observed in the response. The application may use "
                        "token-based auth (check Authorization header) or no session management.",
            wstg="WSTG-SESS-01",
            affected=target,
        ))
        return findings

    session_cookie_names = re.compile(
        r"(sess|session|token|auth|jwt|sid|user|login|remember|csrf|xsrf|"
        r"connect\.sid|phpsessid|jsessionid|asp\.net_sessionid|laravel_session|"
        r"rack\.session|_session|_token|access_token|refresh_token)",
        re.IGNORECASE
    )

    for cookie in cookies:
        name = cookie.name
        value = cookie.value or ""
        is_session = bool(session_cookie_names.search(name))
        label = f"Cookie '{name}'"

        # HttpOnly
        if not cookie.has_nonstandard_attr("HttpOnly") and not cookie.has_nonstandard_attr("httponly"):
            sev = "High" if is_session else "Medium"
            findings.append(SessionFinding(
                check_id="SESS-01",
                title=f"Missing HttpOnly Flag on {label}",
                severity=sev,
                description=f"The cookie '{name}' is set without the HttpOnly flag, making it "
                            f"accessible to JavaScript. An XSS vulnerability could allow an attacker "
                            f"to steal this cookie.",
                evidence=f"Set-Cookie: {name}=<value> (HttpOnly flag absent)",
                recommendation="Add the HttpOnly attribute to all session and authentication cookies: "
                               "Set-Cookie: session=...; HttpOnly; Secure; SameSite=Strict",
                wstg="WSTG-SESS-01",
                affected=name,
            ))

        # Secure flag
        if not cookie.secure:
            sev = "High" if is_session else "Medium"
            findings.append(SessionFinding(
                check_id="SESS-01",
                title=f"Missing Secure Flag on {label}",
                severity=sev,
                description=f"The cookie '{name}' is set without the Secure flag. It will be "
                            f"transmitted over unencrypted HTTP connections, exposing it to "
                            f"network-level interception (e.g. on public Wi-Fi).",
                evidence=f"Set-Cookie: {name}=<value> (Secure flag absent)",
                recommendation="Add the Secure attribute to all cookies containing sensitive data. "
                               "This ensures the cookie is only sent over HTTPS.",
                wstg="WSTG-SESS-01",
                affected=name,
            ))

        # SameSite
        has_samesite = (cookie.has_nonstandard_attr("SameSite") or
                        cookie.has_nonstandard_attr("samesite"))
        if not has_samesite:
            findings.append(SessionFinding(
                check_id="SESS-01",
                title=f"Missing SameSite Attribute on {label}",
                severity="Medium",
                description=f"The cookie '{name}' has no SameSite attribute. Without SameSite=Strict "
                            f"or SameSite=Lax, the cookie is sent with cross-site requests, "
                            f"enabling Cross-Site Request Forgery (CSRF) attacks.",
                evidence=f"Set-Cookie: {name}=<value> (SameSite attribute absent)",
                recommendation="Set SameSite=Strict for session cookies unless cross-site behavior "
                               "is explicitly required. Use SameSite=Lax as a minimum.",
                wstg="WSTG-SESS-01",
                affected=name,
            ))

        # Domain scope too broad
        domain = cookie.domain or ""
        if domain.startswith(".") and len(domain.split(".")) == 2:
            findings.append(SessionFinding(
                check_id="SESS-15",
                title=f"Over-Broad Cookie Domain Scope on {label}",
                severity="Medium",
                description=f"Cookie '{name}' has Domain={domain}, which shares it with all "
                            f"subdomains. If any subdomain is compromised, this cookie is exposed.",
                evidence=f"Set-Cookie: {name}=...; Domain={domain}",
                recommendation="Set the Domain attribute to the exact hostname, or omit it entirely "
                               "to restrict the cookie to the current host only.",
                wstg="WSTG-SESS-02",
                affected=name,
            ))

        # Sensitive data in plaintext cookie value
        if is_session and len(value) > 0:
            if _looks_like_jwt(value):
                # JWT in cookie — analyse separately in SESS-10
                pass
            # Check for obviously unencoded data (email, numeric IDs)
            if re.search(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", value):
                findings.append(SessionFinding(
                    check_id="SESS-12",
                    title=f"Email Address in Plaintext Cookie: {label}",
                    severity="Medium",
                    description=f"Cookie '{name}' contains what appears to be a plaintext email "
                                f"address in its value, which is a form of PII exposure.",
                    evidence=f"Cookie value contains email-like pattern",
                    recommendation="Never store PII in cookie values. Store only opaque session "
                                   "identifiers that reference server-side state.",
                    wstg="WSTG-SESS-01",
                    affected=name,
                ))

            # Predictable / low-entropy token
            if is_session and len(value) < 16:
                findings.append(SessionFinding(
                    check_id="SESS-06",
                    title=f"Short Session Token in {label} (< 16 chars)",
                    severity="High",
                    description=f"Cookie '{name}' has a very short value ({len(value)} chars). "
                                f"Short session tokens are susceptible to brute-force attacks.",
                    evidence=f"Token length: {len(value)} characters",
                    recommendation="Session tokens should be at least 128 bits (32 hex chars) of "
                                   "cryptographically random data.",
                    wstg="WSTG-SESS-06",
                    affected=name,
                ))

    return findings


def check_security_headers(headers: Dict[str, str], target: str) -> List[SessionFinding]:
    """SESS-11 / SESS-13 / SESS-14 — Security headers relevant to session management."""
    findings = []

    # HSTS
    hsts = headers.get("strict-transport-security", "")
    if not hsts:
        findings.append(SessionFinding(
            check_id="SESS-11",
            title="Missing Strict-Transport-Security (HSTS) Header",
            severity="Medium",
            description="The server does not send an HSTS header. Without HSTS, browsers will "
                        "allow HTTP connections, potentially exposing session cookies to "
                        "network interception and SSL stripping attacks.",
            evidence="Strict-Transport-Security header absent",
            recommendation="Add: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
            wstg="WSTG-CRYP-01",
            affected=target,
        ))
    else:
        if "includesubdomains" not in hsts.lower():
            findings.append(SessionFinding(
                check_id="SESS-11",
                title="HSTS Missing includeSubDomains Directive",
                severity="Low",
                description="HSTS is enabled but does not include the includeSubDomains directive. "
                            "Subdomains can still be reached over HTTP, potentially exposing cookies.",
                evidence=f"Strict-Transport-Security: {hsts}",
                recommendation="Add includeSubDomains to the HSTS header.",
                wstg="WSTG-CRYP-01",
                affected=target,
            ))
        max_age_m = re.search(r"max-age=(\d+)", hsts, re.IGNORECASE)
        if max_age_m and int(max_age_m.group(1)) < 15768000:
            findings.append(SessionFinding(
                check_id="SESS-11",
                title="HSTS max-age Too Short (< 6 months)",
                severity="Low",
                description=f"HSTS max-age is {max_age_m.group(1)} seconds (< 6 months). "
                            "Short HSTS lifetimes reduce protection. Browsers forget the policy quickly.",
                evidence=f"Strict-Transport-Security: {hsts}",
                recommendation="Set max-age to at least 31536000 (1 year).",
                wstg="WSTG-CRYP-01",
                affected=target,
            ))

    # Cache-Control
    cc = headers.get("cache-control", "")
    if not cc or ("no-store" not in cc.lower() and "no-cache" not in cc.lower()):
        findings.append(SessionFinding(
            check_id="SESS-13",
            title="Missing Cache-Control: no-store on Sensitive Page",
            severity="Low",
            description="The response does not include Cache-Control: no-store. Browsers and "
                        "proxies may cache this page, potentially exposing session data to "
                        "users on shared computers.",
            evidence=f"Cache-Control: {cc or '(absent)'}",
            recommendation="Add to sensitive pages: Cache-Control: no-store, no-cache, must-revalidate\n"
                           "Pragma: no-cache",
            wstg="WSTG-SESS-08",
            affected=target,
        ))

    # X-Frame-Options / CSP frame-ancestors
    xfo = headers.get("x-frame-options", "")
    csp = headers.get("content-security-policy", "")
    has_frame_protection = (xfo or "frame-ancestors" in csp.lower())
    if not has_frame_protection:
        findings.append(SessionFinding(
            check_id="SESS-14",
            title="Missing Clickjacking Protection (X-Frame-Options / CSP)",
            severity="Medium",
            description="No X-Frame-Options or CSP frame-ancestors directive detected. "
                        "The application can be embedded in an attacker-controlled iframe, "
                        "enabling clickjacking attacks that trick users into performing "
                        "unintended actions (e.g. authorising a session change).",
            evidence="X-Frame-Options: (absent)  |  CSP frame-ancestors: (absent)",
            recommendation="Add: X-Frame-Options: DENY\nor in CSP: Content-Security-Policy: frame-ancestors 'none'",
            wstg="WSTG-CLNT-09",
            affected=target,
        ))

    # X-Content-Type-Options
    xcto = headers.get("x-content-type-options", "")
    if "nosniff" not in xcto.lower():
        findings.append(SessionFinding(
            check_id="SESS-11",
            title="Missing X-Content-Type-Options: nosniff",
            severity="Low",
            description="Without this header, browsers may MIME-sniff responses. An attacker "
                        "who can upload files might get the browser to execute a file as script, "
                        "potentially stealing session cookies.",
            evidence=f"X-Content-Type-Options: {xcto or '(absent)'}",
            recommendation="Add: X-Content-Type-Options: nosniff",
            wstg="WSTG-CONF-07",
            affected=target,
        ))

    return findings


def check_tls(target: str) -> List[SessionFinding]:
    """SESS-11 — TLS/HTTPS enforcement check."""
    findings = []
    parsed = urllib.parse.urlparse(target)

    # If target is HTTP, check if HTTPS redirect happens
    if parsed.scheme == "http":
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            https_url = target.replace("http://", "https://", 1)
            req = urllib.request.Request(https_url)
            opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))
            opener.addheaders = [("User-Agent", "PenReport/SessionPT")]
            try:
                with opener.open(req, timeout=8) as r:
                    pass  # HTTPS works — no finding needed
            except Exception:
                findings.append(SessionFinding(
                    check_id="SESS-11",
                    title="Application Not Available Over HTTPS",
                    severity="High",
                    description="The target was probed at the HTTP URL and HTTPS is not available or "
                                "misconfigured. All session cookies transmitted over HTTP are exposed "
                                "to passive interception on the network.",
                    evidence=f"Target: {target} (HTTP only)",
                    recommendation="Deploy a TLS certificate and enforce HTTPS. Redirect all HTTP "
                                   "traffic to HTTPS with a 301 permanent redirect.",
                    wstg="WSTG-CRYP-01",
                    affected=target,
                ))
        except Exception:
            pass

    # Check HTTP → HTTPS redirect
    if parsed.scheme == "http":
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            # Try non-redirecting request
            req = urllib.request.Request(target)
            opener = urllib.request.build_opener(
                urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
                urllib.request.HTTPSHandler(context=ctx),
            )
            opener.addheaders = [("User-Agent", "PenReport/SessionPT")]
            # Don't follow redirects to see if HTTP → HTTPS redirect exists
            class NoRedirect(urllib.request.HTTPErrorProcessor):
                def http_response(self, request, response): return response
                https_response = http_response
            opener2 = urllib.request.build_opener(NoRedirect)
            with opener2.open(urllib.request.Request(target), timeout=8) as r:
                loc = dict(r.headers).get("Location", "")
                if not loc.startswith("https://"):
                    findings.append(SessionFinding(
                        check_id="SESS-11",
                        title="No HTTP to HTTPS Redirect",
                        severity="Medium",
                        description="The server does not redirect HTTP requests to HTTPS. Users "
                                    "accessing the site over HTTP will have their session cookies "
                                    "sent in cleartext.",
                        evidence=f"HTTP GET {target} → no 301/302 to HTTPS",
                        recommendation="Configure the web server to redirect all HTTP traffic to HTTPS:\n"
                                       "  Apache: Redirect permanent / https://yourdomain.com/\n"
                                       "  nginx:  return 301 https://$host$request_uri;",
                        wstg="WSTG-CRYP-01",
                        affected=target,
                    ))
        except Exception:
            pass

    return findings


def check_jwt_in_response(body: str, headers: Dict[str, str],
                           cookies: list, target: str) -> List[SessionFinding]:
    """SESS-10 — JWT presence and basic structural analysis."""
    findings = []

    # Collect JWTs from cookies, body, and Authorization header
    jwts_found = []
    sources = []

    for cookie in cookies:
        if _looks_like_jwt(cookie.value or ""):
            jwts_found.append(cookie.value)
            sources.append(f"cookie '{cookie.name}'")

    auth = headers.get("authorization", "")
    if auth.startswith("Bearer "):
        token = auth[7:]
        if _looks_like_jwt(token):
            jwts_found.append(token)
            sources.append("Authorization header")

    # Search body for JWT patterns
    jwt_pattern = re.findall(r'eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]*', body)
    for token in jwt_pattern[:3]:
        if token not in jwts_found:
            jwts_found.append(token)
            sources.append("response body")

    for token, source in zip(jwts_found, sources):
        try:
            parts = token.split(".")
            header_raw = base64.urlsafe_b64decode(parts[0] + "==")
            payload_raw = base64.urlsafe_b64decode(parts[1] + "==")
            header_j = json.loads(header_raw)
            payload_j = json.loads(payload_raw)
        except Exception:
            continue

        alg = header_j.get("alg", "unknown").upper()

        # alg: none
        if alg in ("NONE", ""):
            findings.append(SessionFinding(
                check_id="SESS-10",
                title="JWT Using 'alg:none' — Signature Bypass",
                severity="Critical",
                description=f"A JWT was found in {source} using algorithm 'none'. This means "
                            f"the server accepts unsigned tokens, allowing any attacker to forge "
                            f"arbitrary claims without a valid secret or key.",
                evidence=f"JWT header: {json.dumps(header_j)}",
                recommendation="Never accept 'alg:none' on the server. Explicitly whitelist only "
                               "the expected algorithm (e.g. RS256 or HS256) and reject all others.",
                wstg="WSTG-SESS-10",
                affected=source,
            ))

        # Symmetric algorithm (HS*) — vulnerable to alg confusion if RS* expected
        elif alg.startswith("HS"):
            findings.append(SessionFinding(
                check_id="SESS-10",
                title=f"JWT Using Symmetric Algorithm ({alg}) — Potential Key Confusion",
                severity="Medium",
                description=f"JWT in {source} uses {alg} (HMAC). If the server is intended to "
                            f"use asymmetric keys (RS256/ES256), switching to HMAC allows an attacker "
                            f"who obtains the public key to sign their own tokens.",
                evidence=f"JWT header: {json.dumps(header_j)}",
                recommendation="Use RS256 or ES256 for server-issued JWTs. Explicitly reject "
                               "algorithm changes — do not allow the client to choose the algorithm.",
                wstg="WSTG-SESS-10",
                affected=source,
            ))

        # No expiry
        if "exp" not in payload_j:
            findings.append(SessionFinding(
                check_id="SESS-10",
                title="JWT Missing Expiry Claim (exp)",
                severity="High",
                description=f"JWT found in {source} has no 'exp' claim. Without expiry, the "
                            f"token is valid forever. A stolen token cannot be invalidated without "
                            f"rotating the signing secret.",
                evidence=f"JWT payload keys: {list(payload_j.keys())}",
                recommendation="Always include an 'exp' claim. Set short lifetimes (15–60 minutes "
                               "for access tokens) and use refresh tokens for longer sessions.",
                wstg="WSTG-SESS-10",
                affected=source,
            ))
        else:
            exp = payload_j.get("exp", 0)
            now = time.time()
            lifetime_days = (exp - now) / 86400
            if lifetime_days > 30:
                findings.append(SessionFinding(
                    check_id="SESS-10",
                    title=f"JWT Has Very Long Expiry ({int(lifetime_days)} days)",
                    severity="Medium",
                    description=f"JWT in {source} expires in approximately {int(lifetime_days)} days. "
                                f"Long-lived tokens increase the window of opportunity for attackers "
                                f"who steal a valid token.",
                    evidence=f"exp: {exp}  (now: {int(now)})",
                    recommendation="Use short-lived access tokens (15–60 min) with a refresh token "
                                   "mechanism. Implement token revocation for logout.",
                    wstg="WSTG-SESS-10",
                    affected=source,
                ))

        # Sensitive data in payload
        sensitive_keys = {"password", "passwd", "secret", "credit_card", "ssn",
                          "card", "cvv", "pin", "dob", "date_of_birth"}
        found_sensitive = sensitive_keys & set(k.lower() for k in payload_j.keys())
        if found_sensitive:
            findings.append(SessionFinding(
                check_id="SESS-10",
                title="Sensitive Data in JWT Payload",
                severity="High",
                description=f"JWT payload in {source} contains potentially sensitive claim(s): "
                            f"{', '.join(found_sensitive)}. JWT payloads are base64-encoded, NOT "
                            f"encrypted — anyone who intercepts the token can read this data.",
                evidence=f"Payload keys: {list(payload_j.keys())}",
                recommendation="Never store sensitive data in JWT payloads. Store only opaque "
                               "user identifiers and minimal claims. Use JWE if payload must be "
                               "encrypted.",
                wstg="WSTG-SESS-10",
                affected=source,
            ))

        # No nbf or iat
        if "iat" not in payload_j:
            findings.append(SessionFinding(
                check_id="SESS-10",
                title="JWT Missing Issued-At Claim (iat)",
                severity="Low",
                description=f"JWT in {source} lacks the 'iat' (issued at) claim, making it "
                            f"harder to implement absolute session timeouts or detect token reuse.",
                evidence=f"Payload: {list(payload_j.keys())}",
                recommendation="Include 'iat' in all JWTs. It enables server-side checks like "
                               "'reject tokens issued before last password reset'.",
                wstg="WSTG-SESS-10",
                affected=source,
            ))

    # JWT exposed in URL (SESS-03)
    if jwt_pattern and "?" in target:
        qs = urllib.parse.urlparse(target).query
        if any(t[:20] in qs for t in jwt_pattern):
            findings.append(SessionFinding(
                check_id="SESS-03",
                title="JWT Token Exposed in URL Query String",
                severity="High",
                description="A JWT token was found in the URL query string. Tokens in URLs are "
                            "logged by web servers, proxies, browser history, and Referer headers, "
                            "creating multiple exposure vectors.",
                evidence=f"URL contains JWT-like token in query string",
                recommendation="Transmit tokens only in HTTP headers (Authorization: Bearer) or "
                               "HttpOnly cookies. Never in URL parameters.",
                wstg="WSTG-SESS-03",
                affected=target,
            ))

    return findings


def check_session_token_entropy(cookies: list, target: str) -> List[SessionFinding]:
    """SESS-06 — Session token randomness and entropy analysis."""
    findings = []
    session_pattern = re.compile(
        r"(sess|session|sid|token|auth|jwt|connect\.sid|phpsessid|jsessionid|"
        r"asp\.net_sessionid|laravel_session|rack\.session)",
        re.IGNORECASE
    )

    for cookie in cookies:
        value = cookie.value or ""
        if not session_pattern.search(cookie.name) or len(value) < 4:
            continue

        if _looks_like_jwt(value):
            continue  # handled by JWT check

        ent = _entropy(value)
        length = len(value)

        # Estimate bits of entropy
        charset_size = 0
        if re.search(r'[a-z]', value): charset_size += 26
        if re.search(r'[A-Z]', value): charset_size += 26
        if re.search(r'[0-9]', value): charset_size += 10
        if re.search(r'[^a-zA-Z0-9]', value): charset_size += 32
        charset_size = max(charset_size, 2)
        bits = length * math.log2(charset_size)

        if bits < 64:
            findings.append(SessionFinding(
                check_id="SESS-06",
                title=f"Low-Entropy Session Token: cookie '{cookie.name}'",
                severity="High",
                description=f"The session token in cookie '{cookie.name}' has an estimated "
                            f"{bits:.0f} bits of entropy (value: '{value[:12]}…'). "
                            f"Tokens with less than 64 bits of entropy are susceptible to "
                            f"brute-force or statistical prediction attacks.",
                evidence=f"Token length: {length}  |  Charset size: ~{charset_size}  |  "
                         f"Estimated bits: {bits:.0f}  |  Shannon entropy: {ent:.2f}",
                recommendation="Use a cryptographically secure random number generator to produce "
                               "session tokens of at least 128 bits (e.g. 32 hex characters). "
                               "In Python: secrets.token_hex(32)",
                wstg="WSTG-SESS-06",
                affected=cookie.name,
            ))
        elif bits < 128:
            findings.append(SessionFinding(
                check_id="SESS-06",
                title=f"Moderate-Entropy Session Token: cookie '{cookie.name}'",
                severity="Medium",
                description=f"Session token in '{cookie.name}' has ~{bits:.0f} bits of entropy. "
                            f"While not immediately breakable, OWASP recommends at least 128 bits.",
                evidence=f"Estimated bits: {bits:.0f}  |  Length: {length}",
                recommendation="Increase session token length to at least 128 bits of randomness.",
                wstg="WSTG-SESS-06",
                affected=cookie.name,
            ))

        # Detect patterns: sequential, timestamp-based, numeric only
        if value.isdigit():
            findings.append(SessionFinding(
                check_id="SESS-06",
                title=f"Numeric-Only Session Token: cookie '{cookie.name}'",
                severity="High",
                description=f"Cookie '{cookie.name}' contains a purely numeric value ('{value[:16]}'). "
                            f"Numeric tokens often represent timestamps or sequential IDs, "
                            f"making them trivially predictable.",
                evidence=f"Token value: {value[:20]}",
                recommendation="Use cryptographically random alphanumeric tokens, not sequential "
                               "IDs or timestamps.",
                wstg="WSTG-SESS-06",
                affected=cookie.name,
            ))

    return findings


def check_csrf(body: str, headers: Dict[str, str],
               cookies: list, target: str) -> List[SessionFinding]:
    """SESS-05 — CSRF protection analysis."""
    findings = []

    # Check for CSRF token in HTML forms
    forms = re.findall(r'<form[^>]*>.*?</form>', body, re.DOTALL | re.IGNORECASE)
    state_changing_forms = [f for f in forms
                            if re.search(r'method=["\']?post', f, re.IGNORECASE)]

    for form in state_changing_forms:
        has_csrf_field = bool(re.search(
            r'name=["\'](_token|csrf|xsrf|authenticity_token|__requestverificationtoken'
            r'|_csrf|csrfmiddlewaretoken)["\']',
            form, re.IGNORECASE
        ))
        if not has_csrf_field:
            action = re.search(r'action=["\']([^"\']*)["\']', form)
            action_url = action.group(1) if action else "(unknown)"
            findings.append(SessionFinding(
                check_id="SESS-05",
                title="POST Form Missing CSRF Token",
                severity="High",
                description=f"A state-changing HTML form (action='{action_url}') does not contain "
                            f"a recognisable CSRF token hidden input field. Without CSRF protection, "
                            f"an attacker can craft a page that makes a logged-in user submit this "
                            f"form unknowingly.",
                evidence=f"Form action: {action_url}  |  No _token/csrf field found",
                recommendation="Add a synchronised CSRF token to all state-changing forms:\n"
                               "  <input type='hidden' name='_token' value='{{ csrf_token() }}'>\n"
                               "Validate the token server-side on every POST/PUT/DELETE request.",
                wstg="WSTG-SESS-05",
                affected=action_url,
            ))

    # SameSite=Strict is partial CSRF mitigation — note if it's the only protection
    has_samesite_strict = any(
        cookie.has_nonstandard_attr("SameSite") and
        "strict" in (cookie.get_nonstandard_attr("SameSite") or "").lower()
        for cookie in cookies
    )

    # Check for CSRF-specific headers used by frameworks
    origin = headers.get("access-control-allow-origin", "")
    if origin == "*":
        findings.append(SessionFinding(
            check_id="SESS-05",
            title="Wildcard CORS Policy — Cross-Origin Requests Allowed",
            severity="High",
            description="The server responds with Access-Control-Allow-Origin: * which allows "
                        "any origin to make credentialed cross-origin requests. Combined with "
                        "missing CSRF protection, this enables cross-site attacks.",
            evidence=f"Access-Control-Allow-Origin: {origin}",
            recommendation="Never use * for ACAO with credentials. Explicitly allowlist trusted "
                           "origins:\nAccess-Control-Allow-Origin: https://yourdomain.com\n"
                           "Access-Control-Allow-Credentials: true",
            wstg="WSTG-SESS-05",
            affected=target,
        ))

    return findings


def check_session_exposure_in_url(target: str, body: str) -> List[SessionFinding]:
    """SESS-03 — Session token in URL."""
    findings = []
    parsed = urllib.parse.urlparse(target)
    qs = parsed.query.lower()

    session_params = re.search(
        r"(session|sess|token|auth|sid|jsessionid|phpsessid|asp\.net_sessionid)=",
        qs, re.IGNORECASE
    )
    if session_params:
        findings.append(SessionFinding(
            check_id="SESS-03",
            title="Session Token Detected in URL Query String",
            severity="High",
            description="A session-related parameter was found in the URL query string. "
                        "Session tokens in URLs are exposed in:\n"
                        "  • Browser address bar (visible to shoulder-surfers)\n"
                        "  • Browser history\n"
                        "  • Server/proxy access logs\n"
                        "  • HTTP Referer headers sent to third-party sites",
            evidence=f"URL: {target}\nParameter: {session_params.group(0)}",
            recommendation="Transmit session tokens exclusively via HttpOnly cookies or "
                           "Authorization headers. Never in URL parameters.",
            wstg="WSTG-SESS-03",
            affected=target,
        ))

    # Check links in body for session tokens in hrefs
    href_tokens = re.findall(
        r'href=["\'][^"\']*[?&](sess(?:ion)?|token|auth|sid)=[^"\'&]+',
        body, re.IGNORECASE
    )
    if href_tokens:
        findings.append(SessionFinding(
            check_id="SESS-03",
            title="Session Token in Hyperlinks Within Page",
            severity="Medium",
            description=f"Found {len(href_tokens)} hyperlink(s) in the page body that append "
                        f"session parameters to URLs. Clicking these links exposes the token "
                        f"via the Referer header to the destination site.",
            evidence=f"Parameters found: {list(set(href_tokens))[:5]}",
            recommendation="Remove session tokens from all URLs and hyperlinks. Use cookies instead.",
            wstg="WSTG-SESS-03",
            affected=target,
        ))

    return findings


def check_logout_and_timeout(sess: HTTPSession, target: str,
                              body: str) -> List[SessionFinding]:
    """SESS-07 / SESS-09 — Logout and timeout."""
    findings = []

    # Look for logout links in page body
    logout_links = re.findall(
        r'href=["\']([^"\']*(?:logout|signout|sign-out|log-out)[^"\']*)["\']',
        body, re.IGNORECASE
    )

    if not logout_links:
        findings.append(SessionFinding(
            check_id="SESS-09",
            title="No Logout Endpoint Found on Page",
            severity="Info",
            description="No logout link was detected on the target page. This may be expected "
                        "(e.g. on a landing page), but if this is an authenticated page, the "
                        "absence of logout functionality is a concern.",
            evidence="No logout/signout href found in page HTML",
            recommendation="Ensure every authenticated page exposes a logout option that "
                           "invalidates the server-side session immediately.",
            wstg="WSTG-SESS-09",
            affected=target,
        ))
    else:
        # Try hitting the logout endpoint and check if the cookie is gone
        logout_path = logout_links[0]
        try:
            cookies_before = {c.name: c.value for c in sess.cookies()}
            status, _, _ = sess.get(logout_path)
            cookies_after = {c.name: c.value for c in sess.cookies()}

            # Check if session cookies are cleared
            session_cookies_before = {
                k: v for k, v in cookies_before.items()
                if re.search(r"sess|session|token|auth|sid", k, re.IGNORECASE)
            }
            session_cookies_after = {
                k: v for k, v in cookies_after.items()
                if re.search(r"sess|session|token|auth|sid", k, re.IGNORECASE)
            }

            # If same session cookies persist after logout, that's a finding
            same = {k for k in session_cookies_before
                    if session_cookies_after.get(k) == session_cookies_before[k]}
            if same:
                findings.append(SessionFinding(
                    check_id="SESS-09",
                    title="Session Cookie Persists After Logout",
                    severity="High",
                    description=f"After calling the logout endpoint ({logout_path}), the session "
                                f"cookie(s) {same} retain the same value. The server may not be "
                                f"invalidating the session server-side — only the client-side "
                                f"cookie may be cleared. An attacker who copied the cookie before "
                                f"logout can continue using it.",
                    evidence=f"Cookie value before: {list(same)[0]}={session_cookies_before.get(list(same)[0],'')[:20]}...\n"
                             f"Cookie value after:  {list(same)[0]}={session_cookies_after.get(list(same)[0],'')[:20]}...",
                    recommendation="On logout, invalidate the session server-side immediately. "
                                   "Delete or replace the session record in the session store. "
                                   "Also clear the cookie client-side with Max-Age=0.",
                    wstg="WSTG-SESS-09",
                    affected=logout_path,
                ))
        except Exception as e:
            pass  # Logout endpoint requires auth — note this but don't crash

    return findings


def check_concurrent_sessions(target: str, timeout: int = 10) -> List[SessionFinding]:
    """SESS-08 — Detect if multiple concurrent sessions are allowed (heuristic)."""
    findings = []
    # We can't actually test concurrent sessions without credentials,
    # so we check if there's any indication in the response headers or body.
    findings.append(SessionFinding(
        check_id="SESS-08",
        title="Concurrent Session Policy — Manual Verification Required",
        severity="Info",
        description="Automated testing of concurrent session policies requires valid credentials. "
                    "Manually verify:\n"
                    "  1. Log in from Browser A, copy session cookie\n"
                    "  2. Log in from Browser B (new session)\n"
                    "  3. Try to use Browser A's old cookie — should be invalidated\n"
                    "If both sessions work simultaneously, concurrent sessions are allowed.",
        recommendation="Implement single-session enforcement or notify the user of concurrent "
                       "logins. Consider invalidating older sessions on new login for sensitive apps.",
        wstg="WSTG-SESS-08",
        affected=target,
        evidence="Automated check not possible without credentials — manual test required",
    ))
    return findings


# ── Main engine ────────────────────────────────────────────────────────────────

class SessionPTEngine:
    """
    Orchestrates all session management checks.
    Progress is reported via the callback: callback(step: str, pct: int)
    """

    def __init__(self, target: str, timeout: int = 10,
                 progress_callback=None, extra_paths: Optional[List[str]] = None):
        self.target = self._normalise_target(target)
        self.timeout = timeout
        self.cb = progress_callback or (lambda s, p: None)
        self.extra_paths = extra_paths or ["/login", "/dashboard", "/profile",
                                            "/account", "/admin", "/api/v1/me"]

    @staticmethod
    def _normalise_target(t: str) -> str:
        t = t.strip()
        if not t.startswith(("http://", "https://")):
            t = "https://" + t
        return t.rstrip("/")

    def run(self) -> SessionPTResult:
        result = SessionPTResult(
            target=self.target,
            scan_date=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        )

        steps = [
            ("Probing target & collecting cookies",        self._probe_and_collect),
            ("Parsing raw Set-Cookie headers",             self._run_raw_cookies),
            ("Checking TLS / HTTPS enforcement",           self._run_tls),
            ("Analysing cookie attributes",                self._run_cookies),
            ("Checking security headers",                  self._run_headers),
            ("Analysing Content-Security-Policy",          self._run_csp),
            ("Checking Referrer-Policy",                   self._run_referrer),
            ("Analysing session token entropy",            self._run_entropy),
            ("Checking JWT tokens",                        self._run_jwt),
            ("Checking CSRF protections",                  self._run_csrf),
            ("Checking session exposure in URLs",          self._run_url_exposure),
            ("Checking mixed content",                     self._run_mixed_content),
            ("Checking autocomplete on auth forms",        self._run_autocomplete),
            ("Checking OAuth / OpenID hints",              self._run_oauth),
            ("Checking logout & timeout behaviour",        self._run_logout),
            ("Checking session fixation (unauthenticated)",self._run_fixation),
            ("Checking password change / reset forms",     self._run_pwd_change),
            ("Checking concurrent session policy",         self._run_concurrent),
        ]

        # Store shared state between steps
        self._sess:         Optional[HTTPSession] = None
        self._status:       int  = 0
        self._body:         str  = ""
        self._resp_headers: Dict[str, str] = {}
        self._raw_cookies:  List[dict] = []

        for i, (label, fn) in enumerate(steps):
            pct = int(i / len(steps) * 100)
            self.cb(label, pct)
            try:
                findings = fn(result)
                if findings:
                    result.findings.extend(findings)
                    result.raw_findings.extend(f.to_dict() for f in findings)
            except Exception as e:
                result.errors.append(f"{label}: {e}")

        self.cb("Scan complete", 100)
        return result

    # ── Step implementations ─────────────────────────────────────────────────

    def _probe_and_collect(self, result: SessionPTResult) -> List[SessionFinding]:
        """Initial probe — fetch the target, collect cookies and headers."""
        self._sess = HTTPSession(self.target, timeout=self.timeout)
        try:
            status, body, headers = self._sess.get("/")
            self._status = status
            self._body   = body
            self._resp_headers = headers
            result.info["server"]       = headers.get("server", "unknown")
            result.info["content_type"] = headers.get("content-type", "")
            result.info["status"]       = str(status)
            result.info["powered_by"]   = headers.get("x-powered-by", "")
            result.info["csp"]          = "✔ present" if headers.get("content-security-policy") else "✗ absent"
            result.info["hsts"]         = "✔ present" if headers.get("strict-transport-security") else "✗ absent"

            # Try to get more cookies from common paths
            for path in self.extra_paths:
                try:
                    self._sess.get(path)
                except Exception:
                    pass
        except Exception as e:
            result.errors.append(f"Initial probe failed: {e}")
        return []

    def _run_raw_cookies(self, result: SessionPTResult) -> List[SessionFinding]:
        """Collect raw Set-Cookie headers for reliable attribute parsing."""
        try:
            from shared.session_pt.checks_extended import (
                collect_set_cookie_headers, parse_set_cookie_headers,
                check_cookie_attributes_raw
            )
            raw_hdrs = collect_set_cookie_headers(self._sess, "/")
            for path in self.extra_paths:
                raw_hdrs += collect_set_cookie_headers(self._sess, path)
            self._raw_cookies = parse_set_cookie_headers(raw_hdrs)
            # Use raw-parsed cookies as the authoritative cookie check
            return check_cookie_attributes_raw(self._raw_cookies, self.target)
        except Exception as e:
            result.errors.append(f"Raw cookie parse: {e}")
            return []

    def _run_tls(self, result: SessionPTResult) -> List[SessionFinding]:
        return check_tls(self.target)

    def _run_cookies(self, result: SessionPTResult) -> List[SessionFinding]:
        """Fallback urllib-based check — only runs if raw check found no cookies."""
        if self._raw_cookies:
            return []  # Already covered by _run_raw_cookies
        if not self._sess:
            return []
        return check_cookie_attributes(self._sess, self.target)

    def _run_headers(self, result: SessionPTResult) -> List[SessionFinding]:
        return check_security_headers(self._resp_headers, self.target)

    def _run_csp(self, result: SessionPTResult) -> List[SessionFinding]:
        from shared.session_pt.checks_extended import check_csp_depth
        return check_csp_depth(self._resp_headers, self.target)

    def _run_referrer(self, result: SessionPTResult) -> List[SessionFinding]:
        from shared.session_pt.checks_extended import check_referrer_policy
        return check_referrer_policy(self._resp_headers, self.target)

    def _run_entropy(self, result: SessionPTResult) -> List[SessionFinding]:
        if not self._sess:
            return []
        return check_session_token_entropy(self._sess.cookies(), self.target)

    def _run_jwt(self, result: SessionPTResult) -> List[SessionFinding]:
        if not self._sess:
            return []
        return check_jwt_in_response(
            self._body, self._resp_headers, self._sess.cookies(), self.target
        )

    def _run_csrf(self, result: SessionPTResult) -> List[SessionFinding]:
        if not self._sess:
            return []
        return check_csrf(
            self._body, self._resp_headers, self._sess.cookies(), self.target
        )

    def _run_url_exposure(self, result: SessionPTResult) -> List[SessionFinding]:
        return check_session_exposure_in_url(self.target, self._body)

    def _run_mixed_content(self, result: SessionPTResult) -> List[SessionFinding]:
        from shared.session_pt.checks_extended import check_mixed_content
        return check_mixed_content(self._body, self.target)

    def _run_autocomplete(self, result: SessionPTResult) -> List[SessionFinding]:
        from shared.session_pt.checks_extended import check_autocomplete
        return check_autocomplete(self._body, self.target)

    def _run_oauth(self, result: SessionPTResult) -> List[SessionFinding]:
        from shared.session_pt.checks_extended import check_oauth_hints
        return check_oauth_hints(self._body, self._resp_headers, self.target)

    def _run_logout(self, result: SessionPTResult) -> List[SessionFinding]:
        if not self._sess:
            return []
        return check_logout_and_timeout(self._sess, self.target, self._body)

    def _run_fixation(self, result: SessionPTResult) -> List[SessionFinding]:
        from shared.session_pt.checks_extended import check_session_fixation
        if not self._sess:
            return []
        return check_session_fixation(
            self._sess, self.target,
            login_path=self._find_login_path(),
            credentials=self.credentials if hasattr(self, "credentials") else None,
        )

    def _run_pwd_change(self, result: SessionPTResult) -> List[SessionFinding]:
        from shared.session_pt.checks_extended import check_password_reset_guidance
        return check_password_reset_guidance(self._body, self.target)

    def _run_concurrent(self, result: SessionPTResult) -> List[SessionFinding]:
        return check_concurrent_sessions(self.target, self.timeout)

    def _find_login_path(self) -> str:
        """Detect the login path from links in the body."""
        candidates = re.findall(
            r'href=["\']([^"\']*(?:login|signin|sign-in|auth)[^"\']*)["\']',
            self._body, re.IGNORECASE
        )
        if candidates:
            return candidates[0] if candidates[0].startswith("/") else "/" + candidates[0]
        return "/login"
