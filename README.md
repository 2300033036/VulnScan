# VulnScan — Automated Web Application Vulnerability Scanner

Capstone project (KL University, CSE – Cyber Security & Blockchain). Flask + Requests + BeautifulSoup + SQLite, with a dependency-free dashboard.

## Run
```bash
pip install -r requirements.txt
python app.py                      # http://127.0.0.1:5000
SCANNER_ALLOW_LOCAL=1 python app.py   # also allow localhost/private targets (DVWA, Juice Shop labs)
```
Click **Use demo** on the home page to scan the bundled, deliberately vulnerable `/demo-target/` site.

## Account recovery email
Email is required when creating an account and is used only to send password-reset links. Configure SMTP before using password recovery:
```text
SMTP_HOST=smtp.example.com
SMTP_PORT=587
SMTP_USER=your-smtp-user
SMTP_PASSWORD=your-smtp-password
SMTP_FROM=VulnScan <no-reply@example.com>
PUBLIC_BASE_URL=https://your-vulnscan-host.example.com
```
For Gmail, use `smtp.gmail.com`, port `587`, your full Gmail address as `SMTP_USER`, and a Google App Password as `SMTP_PASSWORD` (not your regular account password). STARTTLS is enabled by default. For an SSL SMTP endpoint on port `465`, set `SMTP_USE_SSL=1` instead. Use a URL users can access for `PUBLIC_BASE_URL`. Reset links are single-use and expire after 30 minutes. SMTP failures are shown on the reset page and logged in the Flask console.

## Layout
- `engine.py` – crawler (URL analyzer) + checks: SQLi (error/boolean), reflected XSS, security headers, cookies, CORS, HTTP methods, version banners, exposed files, directory listing, admin exposure, verbose errors, optional default-credential test
- `scoring.py` – severity model, remediation KB, OWASP Top 10 / CWE / ASVS mapping
- `app.py` – REST API, SQLite storage (target_app / scan_run / finding), HTML/JSON/CSV export
- `static/` – dashboard · `templates/report.html` – printable report · `demo_target.py` – training target

## Safety
Consent checkbox required; private/loopback/metadata IPs blocked unless `SCANNER_ALLOW_LOCAL=1` (re-checked on every redirect); request budget per profile; max concurrent scans (`SCANNER_MAX_CONCURRENT`). **Do not expose this app publicly with `SCANNER_ALLOW_LOCAL=1`**, and never deploy `demo_target.py` on the internet.

## Notes
ASVS requirement IDs follow v4.0.3; verify against your edition. Results are heuristic — confirm findings manually.
"# VulnScan" 
"# VulnScan" 
