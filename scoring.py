"""Severity scoring model + remediation knowledge base + OWASP mapping.

Score model (0-10 per finding):
    score = ((0.5 * exploitability) + (0.5 * impact)) * confidence
Exploitability / impact are 1-10 values assigned per check type; confidence is
1.0 (confirmed), 0.8 (likely) or 0.6 (informational / heuristic).

Levels: >=8.5 Critical, >=7 High, >=4 Medium, >=2 Low, else Info.
Site risk (0-100) = 100 * (1 - exp(-sum(score^1.5) / 60)) so a single critical
finding already moves the needle, while many low findings saturate gracefully.
"""
import math

CONFIDENCE = {"confirmed": 1.0, "likely": 0.8, "info": 0.6}

OWASP = {
    "A01": "A01:2021 Broken Access Control",
    "A02": "A02:2021 Cryptographic Failures",
    "A03": "A03:2021 Injection",
    "A04": "A04:2021 Insecure Design",
    "A05": "A05:2021 Security Misconfiguration",
    "A06": "A06:2021 Vulnerable & Outdated Components",
    "A07": "A07:2021 Identification & Authentication Failures",
    "A08": "A08:2021 Software & Data Integrity Failures",
    "A09": "A09:2021 Logging & Monitoring Failures",
    "A10": "A10:2021 Server-Side Request Forgery",
}

# OWASP ASVS 4.0.3 chapters used for the posture view.
ASVS_CHAPTERS = {
    "V3": "Session Management",
    "V4": "Access Control",
    "V5": "Validation, Sanitization & Encoding",
    "V7": "Error Handling & Logging",
    "V9": "Communications",
    "V14": "Configuration",
}

# check_id -> metadata. e = exploitability, i = impact
CHECKS = {
    "sqli-error": dict(
        title="SQL Injection (error-based)", cwe="CWE-89", owasp="A03", e=9, i=10,
        asvs=["V5.3.4"], chapter="V5",
        desc="User input is concatenated into a database query and a database error was returned, "
             "which means an attacker can alter the query and read or modify stored data.",
        fix=["Use parameterized queries / prepared statements for every database call.",
             "Use an ORM or query builder rather than string concatenation.",
             "Validate input against an allow-list of expected types and lengths.",
             "Run the application with a least-privilege database account.",
             "Disable verbose database errors in production."]),
    "sqli-boolean": dict(
        title="SQL Injection (boolean-based, likely)", cwe="CWE-89", owasp="A03", e=8, i=10,
        asvs=["V5.3.4"], chapter="V5",
        desc="The response changed in a way consistent with injected true/false SQL conditions.",
        fix=["Use parameterized queries / prepared statements for every database call.",
             "Validate input against an allow-list of expected types and lengths.",
             "Confirm manually, then apply least-privilege database accounts."]),
    "xss-reflected": dict(
        title="Reflected Cross-Site Scripting (XSS)", cwe="CWE-79", owasp="A03", e=8, i=7,
        asvs=["V5.3.3"], chapter="V5",
        desc="A parameter value is reflected in the HTML response without output encoding, so injected "
             "markup would execute in a victim's browser.",
        fix=["Apply context-aware output encoding (HTML, attribute, JS, URL) to all reflected data.",
             "Use a templating engine with auto-escaping enabled.",
             "Deploy a strict Content-Security-Policy as defence-in-depth.",
             "Set HttpOnly on session cookies so scripts cannot read them."]),
    "hdr-csp": dict(
        title="Missing Content-Security-Policy header", cwe="CWE-693", owasp="A05", e=4, i=5,
        asvs=["V14.4.3"], chapter="V14",
        desc="No CSP is sent, so the browser has no policy restricting where scripts may load from.",
        fix=["Send a Content-Security-Policy header, e.g. default-src 'self'; frame-ancestors 'none'.",
             "Start in Report-Only mode, then enforce once violations are resolved."]),
    "hdr-xfo": dict(
        title="Missing clickjacking protection (X-Frame-Options / frame-ancestors)", cwe="CWE-1021",
        owasp="A05", e=5, i=4, asvs=["V14.4.7"], chapter="V14",
        desc="The page can be embedded in a hostile frame, enabling clickjacking.",
        fix=["Send X-Frame-Options: DENY (or SAMEORIGIN) or CSP frame-ancestors 'none'/'self'."]),
    "hdr-hsts": dict(
        title="Missing HTTP Strict-Transport-Security (HSTS)", cwe="CWE-319", owasp="A02", e=3, i=5,
        asvs=["V14.4.5"], chapter="V14",
        desc="Browsers are not told to always use HTTPS, leaving users open to downgrade attacks.",
        fix=["Send Strict-Transport-Security: max-age=31536000; includeSubDomains over HTTPS."]),
    "hdr-xcto": dict(
        title="Missing X-Content-Type-Options", cwe="CWE-693", owasp="A05", e=3, i=3,
        asvs=["V14.4.4"], chapter="V14",
        desc="Browsers may MIME-sniff responses and execute content as a different type.",
        fix=["Send X-Content-Type-Options: nosniff on all responses."]),
    "hdr-referrer": dict(
        title="Missing Referrer-Policy", cwe="CWE-200", owasp="A05", e=2, i=3,
        asvs=["V14.4.6"], chapter="V14",
        desc="Full URLs (possibly containing tokens) may leak to third parties via the Referer header.",
        fix=["Send Referrer-Policy: strict-origin-when-cross-origin (or no-referrer)."]),
    "hdr-permissions": dict(
        title="Missing Permissions-Policy", cwe="CWE-693", owasp="A05", e=2, i=2,
        asvs=["V14.4"], chapter="V14",
        desc="Powerful browser features (camera, geolocation, ...) are not explicitly restricted.",
        fix=["Send a Permissions-Policy header disabling features the site does not use."]),
    "banner": dict(
        title="Server software version disclosed", cwe="CWE-200", owasp="A05", e=3, i=3,
        asvs=["V14.3.3"], chapter="V14",
        desc="Response headers reveal product and version, helping attackers pick known exploits.",
        fix=["Remove or genericise Server / X-Powered-By headers (e.g. server_tokens off; expose_php=Off)."]),
    "outdated": dict(
        title="Outdated / end-of-life software version", cwe="CWE-1104", owasp="A06", e=6, i=6,
        asvs=["V14.2.1"], chapter="V14",
        desc="The advertised software version is old and likely has publicly known vulnerabilities.",
        fix=["Upgrade to a supported release and subscribe to vendor security advisories.",
             "Add automated dependency / patch management to the deployment pipeline."]),
    "cookie-flags": dict(
        title="Cookie missing security attributes", cwe="CWE-614", owasp="A05", e=4, i=5,
        asvs=["V3.4.1", "V3.4.2", "V3.4.3"], chapter="V3",
        desc="A cookie is set without Secure, HttpOnly and/or SameSite, weakening session protection.",
        fix=["Set Secure (HTTPS only), HttpOnly and SameSite=Lax/Strict on session cookies."]),
    "no-https": dict(
        title="Site served over unencrypted HTTP", cwe="CWE-319", owasp="A02", e=6, i=6,
        asvs=["V9.1.1"], chapter="V9",
        desc="Traffic, including credentials and cookies, can be read or modified in transit.",
        fix=["Serve the whole site over TLS and redirect HTTP to HTTPS.", "Enable HSTS once HTTPS works."]),
    "form-http": dict(
        title="Password form submitted over HTTP", cwe="CWE-523", owasp="A02", e=7, i=7,
        asvs=["V9.1.1"], chapter="V9",
        desc="A form with a password field is served or submitted without TLS.",
        fix=["Serve login pages and post credentials only over HTTPS."]),
    "cors": dict(
        title="Overly permissive CORS policy", cwe="CWE-942", owasp="A05", e=5, i=6,
        asvs=["V14.5.3"], chapter="V14",
        desc="Access-Control-Allow-Origin reflects arbitrary origins (or '*' with credentials).",
        fix=["Allow only an explicit list of trusted origins; never combine wildcard with credentials."]),
    "dir-listing": dict(
        title="Directory listing enabled", cwe="CWE-548", owasp="A05", e=6, i=5,
        asvs=["V4.3.2"], chapter="V4",
        desc="A folder can be browsed publicly and may expose sensitive files or source code.",
        fix=["Disable auto-indexing (Options -Indexes in Apache, autoindex off in nginx).",
             "Add an index file and restrict access to non-public folders."]),
    "sensitive-file": dict(
        title="Sensitive file exposed", cwe="CWE-538", owasp="A05", e=8, i=8,
        asvs=["V14.3.2"], chapter="V14",
        desc="A configuration, backup or repository file is publicly downloadable and may leak secrets.",
        fix=["Remove the file from the web root and rotate any secrets it contained.",
             "Deny access to dotfiles, backups and VCS folders at the web-server level."]),
    "admin-exposed": dict(
        title="Administrative interface reachable without authentication", cwe="CWE-284", owasp="A01",
        e=6, i=7, asvs=["V4.1.1", "V4.2.1"], chapter="V4",
        desc="An admin-style path returned content to an unauthenticated request.",
        fix=["Enforce authentication and role checks server-side on every admin route.",
             "Restrict admin interfaces by network (VPN / IP allow-list)."]),
    "http-methods": dict(
        title="Dangerous HTTP methods enabled", cwe="CWE-749", owasp="A05", e=4, i=5,
        asvs=["V13.2.1"], chapter="V14",
        desc="The server advertises methods such as TRACE, PUT or DELETE.",
        fix=["Disable TRACE/PUT/DELETE unless required, and enforce authorisation on those that remain."]),
    "error-disclosure": dict(
        title="Verbose error / stack trace disclosure", cwe="CWE-209", owasp="A05", e=4, i=5,
        asvs=["V7.4.1"], chapter="V7",
        desc="Error output reveals internal paths, framework details or stack traces.",
        fix=["Return generic error pages; log details server-side only.", "Disable debug mode in production."]),
    "default-creds": dict(
        title="Default credentials accepted", cwe="CWE-1392", owasp="A07", e=10, i=9,
        asvs=["V2.1.1"], chapter="V3",
        desc="A login form accepted a well-known default username/password pair.",
        fix=["Change all default credentials immediately and enforce a strong password policy.",
             "Add rate-limiting / lockout and multi-factor authentication."]),
    "login-autocomplete": dict(
        title="Login form lacks brute-force protection signals", cwe="CWE-307", owasp="A07", e=3, i=4,
        asvs=["V2.2.1"], chapter="V3",
        desc="A login form was found with no visible CAPTCHA / anti-automation token.",
        fix=["Add rate-limiting, account lockout or CAPTCHA to authentication endpoints."]),
}


def level_for(score: float) -> str:
    if score >= 8.5:
        return "Critical"
    if score >= 7:
        return "High"
    if score >= 4:
        return "Medium"
    if score >= 2:
        return "Low"
    return "Info"


def score_finding(check_id: str, confidence: str = "confirmed") -> dict:
    m = CHECKS[check_id]
    s = (0.5 * m["e"] + 0.5 * m["i"]) * CONFIDENCE[confidence]
    s = round(min(s, 10.0), 1)
    return {"score": s, "level": level_for(s), "exploitability": m["e"], "impact": m["i"]}


def site_risk(findings) -> int:
    total = sum((f["score"] ** 1.5) for f in findings)
    return int(round(100 * (1 - math.exp(-total / 60))))


def grade(risk: int) -> str:
    return "A" if risk < 10 else "B" if risk < 30 else "C" if risk < 55 else "D" if risk < 80 else "F"
