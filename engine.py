"""Detection engine: URL analyzer (crawler) + vulnerability checks.

Only use against systems you own or have written permission to test.
"""
import hashlib
import ipaddress
import random
import re
import socket
import string
import threading
import time
from urllib.parse import urljoin, urlparse, urlunparse, parse_qsl, urlencode

import requests
from bs4 import BeautifulSoup

from scoring import CHECKS, score_finding

UA = "VulnScanner-Edu/1.0 (authorised security testing; KL University capstone)"
SKIP_EXT = re.compile(r"\.(png|jpe?g|gif|svg|ico|webp|css|js|map|woff2?|ttf|eot|pdf|zip|gz|mp4|mp3|avi|mov|exe|dmg)(\?|$)", re.I)

SQL_ERRORS = re.compile(
    r"(you have an error in your sql syntax|warning: mysqli?_|mysql_fetch|unclosed quotation mark|"
    r"quoted string not properly terminated|pg_query\(\)|postgresql.*error|psycopg2\.|"
    r"sqlite[3]?\.operationalerror|sqlite_error|near \".*\": syntax error|unrecognized token|"
    r"ora-\d{5}|microsoft ole db provider|odbc (sql|microsoft)|sqlstate\[|syntax error at or near|"
    r"sqlexception|jdbc\.|org\.hibernate|incorrect syntax near)", re.I)

ERROR_SIGS = [
    (re.compile(r"Traceback \(most recent call last\)"), "Python stack trace"),
    (re.compile(r"Werkzeug Debugger|The debugger caught an exception"), "Werkzeug debugger exposed"),
    (re.compile(r"Whitelabel Error Page"), "Spring Whitelabel error page"),
    (re.compile(r"(Fatal error|Parse error): .{0,120} on line \d+"), "PHP error with file path"),
    (re.compile(r"at (java|org|com)\.[\w.$]+\([\w.]+:\d+\)"), "Java stack trace"),
    (re.compile(r"Stack trace:|System\.\w+Exception"), ".NET stack trace"),
]

SENSITIVE = [
    ("/.git/HEAD", lambda b, ct: b.startswith("ref:"), "Git repository metadata"),
    ("/.git/config", lambda b, ct: "[core]" in b, "Git config"),
    ("/.env", lambda b, ct: bool(re.search(r"^[A-Z][A-Z0-9_]{2,}\s*=", b, re.M)) and "html" not in ct, ".env secrets file"),
    ("/.htpasswd", lambda b, ct: bool(re.search(r"^\w+:\S{8,}", b, re.M)) and "html" not in ct, "htpasswd credentials"),
    ("/phpinfo.php", lambda b, ct: "PHP Version" in b or "phpinfo()" in b, "phpinfo() page"),
    ("/server-status", lambda b, ct: "Apache Server Status" in b, "Apache server-status"),
    ("/backup.sql", lambda b, ct: bool(re.search(r"CREATE TABLE|INSERT INTO", b)), "SQL backup"),
    ("/db.sql", lambda b, ct: bool(re.search(r"CREATE TABLE|INSERT INTO", b)), "SQL dump"),
    ("/dump.sql", lambda b, ct: bool(re.search(r"CREATE TABLE|INSERT INTO", b)), "SQL dump"),
    ("/backup.zip", lambda b, ct: b.startswith("PK") and "html" not in ct, "Backup archive"),
    ("/config.php.bak", lambda b, ct: "<?php" in b, "PHP config backup"),
    ("/web.config", lambda b, ct: "<configuration" in b, "web.config"),
    ("/WEB-INF/web.xml", lambda b, ct: "<web-app" in b, "Java web.xml"),
    ("/.DS_Store", lambda b, ct: "Bud1" in b, "macOS .DS_Store"),
    ("/composer.lock", lambda b, ct: '"packages"' in b, "composer.lock dependency list"),
]
DIR_CANDIDATES = ["/uploads/", "/images/", "/files/", "/backup/", "/backups/", "/logs/", "/tmp/",
                  "/assets/", "/static/", "/public/", "/data/", "/css/", "/js/", "/includes/"]
ADMIN_CANDIDATES = ["/admin", "/admin/", "/administrator", "/dashboard", "/manage", "/console", "/admin.php"]
DEFAULT_CREDS = [("admin", "admin"), ("admin", "password"), ("root", "root"), ("test", "test")]

OUTDATED_RULES = [
    (re.compile(r"Apache/(\d+)\.(\d+)", re.I), lambda m: (int(m[1]), int(m[2])) < (2, 4)),
    (re.compile(r"nginx/(\d+)\.(\d+)", re.I), lambda m: (int(m[1]), int(m[2])) < (1, 20)),
    (re.compile(r"PHP/(\d+)\.(\d+)", re.I), lambda m: (int(m[1]), int(m[2])) < (8, 1)),
    (re.compile(r"Microsoft-IIS/(\d+)", re.I), lambda m: int(m[1]) < 8),
    (re.compile(r"OpenSSL/(\d+)\.(\d+)", re.I), lambda m: (int(m[1]), int(m[2])) < (1, 1)),
    (re.compile(r"Python/(\d+)", re.I), lambda m: int(m[1]) < 3),
]

PROFILES = {
    "quick": dict(max_pages=5, max_depth=2, max_points=5, max_requests=100),
    "standard": dict(max_pages=30, max_depth=3, max_points=25, max_requests=700),
    "deep": dict(max_pages=80, max_depth=4, max_points=60, max_requests=1800),
}


class ScanCancelled(Exception):
    pass


class TargetNotAllowed(Exception):
    pass


def _is_private(host: str) -> bool:
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        raise TargetNotAllowed(f"Cannot resolve host '{host}'")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified:
            return True
    return False


def validate_target(url: str, allow_local: bool, allowed_port: int = None):
    """Raise TargetNotAllowed if the URL must not be scanned. Returns normalised URL."""
    p = urlparse(url if "://" in url else "http://" + url)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise TargetNotAllowed("Only http:// and https:// URLs are supported.")
    if p.username or p.password:
        raise TargetNotAllowed("URLs with embedded credentials are not allowed.")
    origin = f"{p.scheme}://{p.netloc}"
    own_server = p.hostname in ("localhost", "127.0.0.1") and allowed_port is not None and p.port == allowed_port
    if _is_private(p.hostname) and not allow_local and not own_server:
        raise TargetNotAllowed(
            "Private / loopback addresses are blocked on this server. "
            "Use the built-in demo target, or start the app with SCANNER_ALLOW_LOCAL=1 to scan local labs (DVWA, Juice Shop).")
    return urlunparse((p.scheme, p.netloc, p.path or "/", "", p.query, ""))


class Scanner:
    def __init__(self, target, options=None, allow_local=False, allowed_port=None,
                 on_progress=None, on_log=None, cancel: threading.Event = None):
        self.target = validate_target(target, allow_local, allowed_port)
        o = options or {}
        self.profile = PROFILES.get(o.get("profile", "standard"), PROFILES["standard"])
        self.mods = {"headers": True, "files": True, "injection": True, "access": True, "auth": False}
        self.mods.update({k: bool(v) for k, v in (o.get("modules") or {}).items() if k in self.mods})
        self.delay = float(o.get("delay", 0.05))
        self.allow_local = allow_local
        self.allowed_port = allowed_port
        self.on_progress = on_progress or (lambda *a: None)
        self.on_log = on_log or (lambda *a: None)
        self.cancel = cancel or threading.Event()
        p = urlparse(self.target)
        self.origin = f"{p.scheme}://{p.netloc}"
        self.host = p.netloc
        base_path = p.path.rsplit("/", 1)[0] if p.path else ""
        self.bases = [self.origin] + ([self.origin + base_path] if base_path else [])
        try:
            self.local = _is_private(p.hostname)
        except TargetNotAllowed:
            self.local = False
        self.s = requests.Session()
        self.s.headers["User-Agent"] = UA
        self.requests_made = 0
        self.findings, self._seen = [], set()
        self.pages, self.forms, self.points = {}, [], []
        self.cookies_seen = {}
        self.baseline404 = None

    # ---------- plumbing ----------
    def log(self, msg, level="info"):
        self.on_log(level, msg)

    def _check(self):
        if self.cancel.is_set():
            raise ScanCancelled()
        if self.requests_made >= self.profile["max_requests"]:
            raise ScanCancelled("request budget reached")

    def fetch(self, url, method="GET", data=None, headers=None, max_bytes=300_000):
        """HTTP request with manual redirect following + SSRF guard on every hop."""
        self._check()
        time.sleep(self.delay)
        for _ in range(5):
            validate_target(url, self.allow_local, self.allowed_port)
            self.requests_made += 1
            try:
                r = self.s.request(method, url, data=data if method != "GET" else None,
                                   params=None, headers=headers, timeout=8, allow_redirects=False, stream=True)
                body = b""
                for chunk in r.iter_content(8192):
                    body += chunk
                    if len(body) >= max_bytes:
                        break
                r._content = body
                r.close()
            except requests.RequestException as e:
                self.log(f"request failed: {url} ({type(e).__name__})", "warn")
                return None
            if r.is_redirect and r.headers.get("Location"):
                url = urljoin(url, r.headers["Location"])
                if method != "GET" and r.status_code in (301, 302, 303):
                    method, data = "GET", None
                continue
            r.final_url = url
            return r
        return None

    def add(self, check_id, url, evidence, confidence="confirmed", param=None, request=None, detail=None):
        key = (check_id, url.split("?")[0] if check_id.startswith("hdr") else url, param, detail)
        if key in self._seen:
            return
        self._seen.add(key)
        meta = CHECKS[check_id]
        sc = score_finding(check_id, confidence)
        self.findings.append({
            "check_id": check_id, "title": meta["title"] + (f" — {detail}" if detail else ""),
            "url": url, "param": param, "owasp": meta["owasp"], "cwe": meta["cwe"],
            "asvs": meta["asvs"], "chapter": meta["chapter"], "description": meta["desc"],
            "remediation": meta["fix"], "evidence": evidence[:1200], "request": request,
            "confidence": confidence, **sc,
        })
        self.log(f"[{sc['level']}] {meta['title']} @ {url}", "finding")

    # ---------- crawler / URL analyzer ----------
    def crawl(self):
        self.log(f"Crawling {self.target} (max {self.profile['max_pages']} pages, depth {self.profile['max_depth']})")
        queue, seen = [(self.target, 0)], {self.target}
        while queue and len(self.pages) < self.profile["max_pages"]:
            url, depth = queue.pop(0)
            r = self.fetch(url)
            if r is None:
                continue
            ct = r.headers.get("Content-Type", "")
            self.pages[url] = r
            self._collect_cookies(r, url)
            if "html" not in ct.lower():
                continue
            soup = BeautifulSoup(r.text, "html.parser")
            if url.split("?")[0] == self.target.split("?")[0] or len(self.pages) == 1:
                pass
            for a in soup.find_all(["a", "iframe"], href=True) + soup.find_all("iframe", src=True):
                href = a.get("href") or a.get("src")
                nxt = self._norm(urljoin(url, href))
                if nxt and nxt not in seen and depth < self.profile["max_depth"]:
                    seen.add(nxt)
                    queue.append((nxt, depth + 1))
            for f in soup.find_all("form"):
                self._add_form(f, url)
            self.on_progress(5 + int(25 * len(self.pages) / self.profile["max_pages"]), "Crawling",
                             f"{len(self.pages)} pages mapped")
        self._build_points()
        self.log(f"Crawl complete: {len(self.pages)} pages, {len(self.forms)} forms, {len(self.points)} injection points")

    def _norm(self, u):
        p = urlparse(u)
        if p.scheme not in ("http", "https") or p.netloc != self.host or SKIP_EXT.search(p.path):
            return None
        return urlunparse((p.scheme, p.netloc, p.path or "/", "", p.query, ""))

    def _add_form(self, f, page_url):
        action = urljoin(page_url, f.get("action") or page_url)
        nact = self._norm(action)
        if not nact:
            return
        method = (f.get("method") or "get").upper()
        fields = []
        for el in f.find_all(["input", "textarea", "select"]):
            name = el.get("name")
            if not name:
                continue
            typ = (el.get("type") or ("textarea" if el.name == "textarea" else "text")).lower()
            val = el.get("value") or ""
            if el.name == "select":
                opt = el.find("option")
                val = (opt.get("value") if opt and opt.has_attr("value") else (opt.text if opt else "")) or ""
            fields.append({"name": name, "type": typ, "value": val})
        sig = (nact, method, tuple(x["name"] for x in fields))
        if any(sig == g["sig"] for g in self.forms):
            return
        self.forms.append({"sig": sig, "action": nact, "method": method, "fields": fields, "page": page_url})
        if any(x["type"] == "password" for x in fields) and page_url.startswith("http://") and not self.local:
            self.add("form-http", page_url, f"Form posting to {nact} contains a password field and is served over HTTP.", "confirmed")

    def _build_points(self):
        pts, seen = [], set()
        for url in self.pages:
            qs = parse_qsl(urlparse(url).query, keep_blank_values=True)
            if qs:
                base = url.split("?")[0]
                sig = (base, "GET", tuple(sorted(k for k, _ in qs)))
                if sig not in seen:
                    seen.add(sig)
                    pts.append({"url": base, "method": "GET", "params": {k: v for k, v in qs}, "kind": "url"})
        for f in self.forms:
            testable = {x["name"]: x["value"] for x in f["fields"]
                        if x["type"] not in ("submit", "button", "file", "image", "reset", "checkbox", "radio")}
            if not testable:
                continue
            defaults = {x["name"]: x["value"] for x in f["fields"]}
            sig = (f["action"], f["method"], tuple(sorted(testable)))
            if sig not in seen:
                seen.add(sig)
                pts.append({"url": f["action"], "method": f["method"], "params": defaults,
                            "test": list(testable), "kind": "form"})
        self.points = pts[: self.profile["max_points"]]

    def _collect_cookies(self, r, url):
        try:
            raw = r.raw.headers.getlist("Set-Cookie")
        except Exception:
            raw = []
        for c in raw:
            name = c.split("=", 1)[0].strip()
            self.cookies_seen.setdefault(name, (c, url))

    # ---------- passive checks ----------
    def check_headers(self):
        self.log("Analysing security headers, cookies and transport")
        r = self.pages.get(self.target) or next(iter(self.pages.values()), None)
        if r is None:
            return
        h, url = {k.lower(): v for k, v in r.headers.items()}, self.target
        https = self.target.startswith("https://")
        ev = lambda name: f"Response headers of {url} do not include '{name}'."
        csp = h.get("content-security-policy", "")
        if not csp:
            self.add("hdr-csp", url, ev("Content-Security-Policy"))
        if "x-frame-options" not in h and "frame-ancestors" not in csp:
            self.add("hdr-xfo", url, ev("X-Frame-Options"))
        if https and "strict-transport-security" not in h:
            self.add("hdr-hsts", url, ev("Strict-Transport-Security"))
        if "x-content-type-options" not in h:
            self.add("hdr-xcto", url, ev("X-Content-Type-Options"))
        if "referrer-policy" not in h:
            self.add("hdr-referrer", url, ev("Referrer-Policy"), "info")
        if "permissions-policy" not in h:
            self.add("hdr-permissions", url, ev("Permissions-Policy"), "info")
        if not https and not self.local:
            self.add("no-https", url, "Target URL uses http:// and did not redirect to HTTPS.")
        elif not https:
            self.add("no-https", url, "Target is served over plain HTTP (acceptable for a local lab, but never in production).", "info")
        banner = " ".join(filter(None, [h.get("server"), h.get("x-powered-by")]))
        if banner and re.search(r"\d", banner):
            self.add("banner", url, f"Server: {h.get('server', '-')}  |  X-Powered-By: {h.get('x-powered-by', '-')}", "confirmed")
            for rx, old in OUTDATED_RULES:
                m = rx.search(banner)
                if m and old(m):
                    self.add("outdated", url, f"Advertised version '{m.group(0)}' is end-of-life.", "likely", detail=m.group(0))
        for name, (raw, curl) in self.cookies_seen.items():
            low = raw.lower()
            miss = []
            if "httponly" not in low:
                miss.append("HttpOnly")
            if "samesite" not in low:
                miss.append("SameSite")
            if https and "secure" not in low:
                miss.append("Secure")
            if miss:
                self.add("cookie-flags", curl, f"Set-Cookie: {raw[:200]}\nMissing: {', '.join(miss)}",
                         "confirmed", param=name, detail=name)
        # CORS
        cr = self.fetch(self.target, headers={"Origin": "https://evil.example"})
        if cr is not None:
            acao, acac = cr.headers.get("Access-Control-Allow-Origin", ""), cr.headers.get("Access-Control-Allow-Credentials", "")
            if acao == "https://evil.example":
                self.add("cors", url, f"Origin https://evil.example was reflected (ACAC: {acac or 'absent'}).",
                         "confirmed" if acac.lower() == "true" else "likely")
        # Methods
        orr = self.fetch(self.origin + "/", method="OPTIONS")
        if orr is not None:
            allow = orr.headers.get("Allow", "")
            bad = [m for m in ("TRACE", "PUT", "DELETE", "CONNECT") if m in allow.upper()]
            if bad:
                self.add("http-methods", self.origin + "/", f"Allow: {allow}", "likely", detail=", ".join(bad))
        # Verbose error pages
        for url2, resp in list(self.pages.items())[:20]:
            self._error_scan(resp, url2)

    def _error_scan(self, resp, url):
        for rx, label in ERROR_SIGS:
            m = rx.search(resp.text or "")
            if m:
                self.add("error-disclosure", url, f"{label}: …{m.group(0)[:160]}…", "confirmed", detail=label)
                return

    # ---------- discovery probes ----------
    def _soft404(self):
        junk = "/" + "".join(random.choices(string.ascii_lowercase, k=14))
        r = self.fetch(self.origin + junk)
        self.baseline404 = (r.status_code, len(r.text), BeautifulSoup(r.text, "html.parser").title) if r is not None else (404, 0, None)
        if r is not None:
            self._error_scan(r, self.origin + junk)

    def _is_soft404(self, r):
        st, ln, _ = self.baseline404
        return st == 200 and r.status_code == 200 and abs(len(r.text) - ln) < max(40, ln * 0.05)

    def check_files(self):
        self.log("Probing for exposed files, directory listings and admin paths")
        self._soft404()
        total = (len(SENSITIVE) + len(DIR_CANDIDATES) + len(ADMIN_CANDIDATES)) * len(self.bases)
        n = 0
        for base in self.bases:
            for path, sig, label in SENSITIVE:
                n += 1
                self.on_progress(32 + int(18 * n / total), "Discovery", f"Probing {path}")
                r = self.fetch(base + path, max_bytes=80_000)
                if r is None or r.status_code != 200 or self._is_soft404(r):
                    continue
                body = r.content.decode("latin-1", "ignore")
                if sig(body, r.headers.get("Content-Type", "").lower()):
                    snippet = body[:160].replace("\n", " ⏎ ")
                    self.add("sensitive-file", base + path, f"{label} is downloadable. First bytes: {snippet}", "confirmed", detail=label)
            dirs = set(DIR_CANDIDATES)
            if base == self.origin:
                for u in self.pages:
                    parts = urlparse(u).path.rstrip("/").split("/")[:-1]
                    for i in range(2, len(parts) + 1):
                        dirs.add("/".join(parts[:i]) + "/")
            for d in sorted(dirs)[:40]:
                n += 1
                self.on_progress(32 + int(18 * min(n, total) / total), "Discovery", f"Probing {d}")
                url = (self.origin + d) if d in dirs and d not in DIR_CANDIDATES else base + d
                r = self.fetch(url, max_bytes=60_000)
                if r is None or r.status_code != 200 or self._is_soft404(r):
                    continue
                if re.search(r"<title>\s*Index of /|Directory listing for|<h1>Index of|Parent Directory", r.text, re.I):
                    self.add("dir-listing", url, "Auto-index page returned:\n" + re.sub(r"\s+", " ", r.text)[:300])
            if self.mods["access"]:
                for d in ADMIN_CANDIDATES:
                    n += 1
                    r = self.fetch(base + d, max_bytes=80_000)
                    if r is None or r.status_code != 200 or self._is_soft404(r):
                        continue
                    soup = BeautifulSoup(r.text, "html.parser")
                    if soup.find("input", {"type": "password"}):
                        continue  # a login page is the expected behaviour
                    title = soup.title.string.strip() if soup.title and soup.title.string else "(no title)"
                    self.add("admin-exposed", base + d, f"HTTP 200 without credentials. Page title: {title}", "likely", detail=d)

    # ---------- injection checks ----------
    def _send(self, pt, params):
        if pt["method"] == "GET":
            sep = "&" if "?" in pt["url"] else "?"
            return self.fetch(pt["url"] + sep + urlencode(params))
        return self.fetch(pt["url"], method="POST", data=params,
                          headers={"Content-Type": "application/x-www-form-urlencoded"})

    def check_injection(self):
        self.log(f"Testing {len(self.points)} injection points for SQLi and XSS")
        for idx, pt in enumerate(self.points):
            self.on_progress(52 + int(43 * idx / max(1, len(self.points))), "Injection tests", f"{pt['method']} {pt['url']}")
            names = pt.get("test") or list(pt["params"])
            base1 = self._send(pt, pt["params"])
            if base1 is None:
                continue
            base2 = self._send(pt, pt["params"])
            stable = base2 is not None and base1.text == base2.text
            base_err = bool(SQL_ERRORS.search(base1.text))
            for name in names[:6]:
                self._test_sqli(pt, name, base1, stable, base_err)
                self._test_xss(pt, name)

    def _mut(self, pt, name, value):
        p = dict(pt["params"])
        p[name] = value
        return p

    def _req_desc(self, pt, params):
        if pt["method"] == "GET":
            return "GET " + pt["url"] + "?" + urlencode(params)
        return f"POST {pt['url']}  body: {urlencode(params)}"

    def _test_sqli(self, pt, name, base, stable, base_err):
        orig = pt["params"].get(name) or "1"
        if not base_err:
            for payload in ("'", '"', orig + "'", "')"):
                params = self._mut(pt, name, payload)
                r = self._send(pt, params)
                if r is None:
                    return
                m = SQL_ERRORS.search(r.text)
                if m:
                    self.add("sqli-error", pt["url"], f"Payload {payload!r} in '{name}' produced a database error:\n…{r.text[max(0, m.start()-60):m.end()+100]}…".replace("\n\n", "\n"),
                             "confirmed", param=name, request=self._req_desc(pt, params))
                    return
        if stable and not base_err:
            for t, f in ((orig + "' AND '1'='1", orig + "' AND '1'='2"), (orig + " AND 1=1", orig + " AND 1=2")):
                rt, rf = self._send(pt, self._mut(pt, name, t)), self._send(pt, self._mut(pt, name, f))
                if rt is None or rf is None:
                    return
                lt, lf, lb = len(rt.text), len(rf.text), len(base.text)
                if (abs(lt - lb) <= max(8, lb * 0.02) and abs(lf - lb) > max(30, lb * 0.08)
                        and rt.status_code == base.status_code and not SQL_ERRORS.search(rf.text)):
                    self.add("sqli-boolean", pt["url"],
                             f"Parameter '{name}': true-condition response ≈ baseline ({lt} B vs {lb} B) but false-condition differs ({lf} B).\nTrue: {t!r}\nFalse: {f!r}",
                             "likely", param=name, request=self._req_desc(pt, self._mut(pt, name, f)))
                    return

    def _test_xss(self, pt, name):
        marker = "vsx" + hashlib.md5(str(random.random()).encode()).hexdigest()[:7]
        payload = f'{marker}"><svg/onload=alert(1)>'
        params = self._mut(pt, name, payload)
        r = self._send(pt, params)
        if r is None or "html" not in r.headers.get("Content-Type", "").lower():
            return
        i = r.text.find(f'{marker}"><svg/onload=alert(1)>')
        if i >= 0:
            self.add("xss-reflected", pt["url"],
                     f"Injected markup returned unencoded in the response:\n…{r.text[max(0, i-50):i+len(payload)+40]}…",
                     "confirmed", param=name, request=self._req_desc(pt, params))

    # ---------- authentication check (opt-in) ----------
    def check_auth(self):
        logins = [f for f in self.forms if any(x["type"] == "password" for x in f["fields"])]
        self.log(f"Auth module: {len(logins)} login forms found")
        for f in logins[:3]:
            user_f = next((x["name"] for x in f["fields"] if x["type"] in ("text", "email")), None)
            pass_f = next(x["name"] for x in f["fields"] if x["type"] == "password")
            if not user_f:
                continue
            defaults = {x["name"]: x["value"] for x in f["fields"]}
            pt = {"url": f["action"], "method": f["method"], "params": defaults}
            junk = self._send(pt, {**defaults, user_f: "zz_nouser", pass_f: "zz_nopass"})
            if junk is None:
                continue
            fail = lambda r: bool(BeautifulSoup(r.text, "html.parser").find("input", {"type": "password"})) or \
                re.search(r"incorrect|invalid|failed|wrong|denied", r.text, re.I)
            if not fail(junk):
                continue  # cannot differentiate success from failure reliably
            if not (re.search(r"captcha|csrf|token", " ".join(x["name"] for x in f["fields"]), re.I)):
                self.add("login-autocomplete", f["page"], f"Login form at {f['action']} has no CAPTCHA / anti-automation field.", "info")
            for u, p in DEFAULT_CREDS:
                r = self._send(pt, {**defaults, user_f: u, pass_f: p})
                if r is not None and not fail(r) and re.search(r"log ?out|sign ?out|welcome", r.text, re.I):
                    self.add("default-creds", f["action"], f"Credentials {u}/{p} produced a logged-in looking response.", "likely", detail=f"{u}/{p}")
                    break

    # ---------- orchestration ----------
    def run(self):
        t0 = time.time()
        try:
            self.on_progress(2, "Starting", "Validating target")
            r = self.fetch(self.target)
            if r is None:
                raise RuntimeError("Target did not respond. Check the URL and that the host is reachable.")
            self.crawl()
            if self.mods["headers"]:
                self.on_progress(31, "Passive checks", "Headers, cookies, CORS")
                self.check_headers()
            if self.mods["files"]:
                self.check_files()
            if self.mods["injection"]:
                self.check_injection()
            if self.mods["auth"]:
                self.on_progress(96, "Auth module", "Default-credential checks")
                self.check_auth()
        except ScanCancelled as e:
            self.log(f"Scan stopped early: {e or 'cancelled by user'}", "warn")
        self.findings.sort(key=lambda f: -f["score"])
        return {"findings": self.findings, "pages": len(self.pages), "forms": len(self.forms),
                "points": len(self.points), "requests": self.requests_made, "duration": round(time.time() - t0, 1),
                "cancelled": self.cancel.is_set()}
