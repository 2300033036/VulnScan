"""Automated Web Application Vulnerability Scanner — Flask app.

Run:   python app.py            (http://127.0.0.1:5000)
Local labs (DVWA / Juice Shop on localhost):  SCANNER_ALLOW_LOCAL=1 python app.py
"""
import csv
import io
import json
import os
import sqlite3
import threading
import time
import uuid
from datetime import datetime, timezone
from urllib.parse import urlparse

from flask import Flask, Response, abort, jsonify, render_template, request, send_from_directory

from demo_target import demo
from auth import current_user_id, setup_auth
from engine import PROFILES, Scanner, TargetNotAllowed, validate_target
from scoring import ASVS_CHAPTERS, CHECKS, OWASP, grade, site_risk

BASE = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("SCANNER_DB", os.path.join(BASE, "scans.db"))
ALLOW_LOCAL = os.environ.get("SCANNER_ALLOW_LOCAL", "0") == "1"
MAX_CONCURRENT = int(os.environ.get("SCANNER_MAX_CONCURRENT", "2"))

app = Flask(__name__, static_folder="static", template_folder="templates")
app.register_blueprint(demo)

JOBS = {}          # scan_id -> live state
LOCK = threading.Lock()


# ---------------------------------------------------------------- database
def db():
    c = sqlite3.connect(DB_PATH)
    c.row_factory = sqlite3.Row
    return c


def init_db():
    with db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS target_app(target_id INTEGER PRIMARY KEY AUTOINCREMENT, url TEXT UNIQUE, auth_scope TEXT, created_at TEXT);
        CREATE TABLE IF NOT EXISTS scan_run(scan_id TEXT PRIMARY KEY, target_id INTEGER, url TEXT, profile TEXT, options TEXT,
            status TEXT, started_at TEXT, finished_at TEXT, summary TEXT, consent_ip TEXT,
            FOREIGN KEY(target_id) REFERENCES target_app(target_id));
        CREATE TABLE IF NOT EXISTS finding(finding_id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id TEXT, data TEXT,
            FOREIGN KEY(scan_id) REFERENCES scan_run(scan_id));
        """)


init_db()
setup_auth(app, db)

def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# ---------------------------------------------------------------- summary
def summarise(findings, stats):
    levels = {k: 0 for k in ("Critical", "High", "Medium", "Low", "Info")}
    owasp, chapters = {}, {}
    for f in findings:
        levels[f["level"]] += 1
        owasp[f["owasp"]] = owasp.get(f["owasp"], 0) + 1
        chapters.setdefault(f["chapter"], []).append(f)
    risk = site_risk(findings)
    asvs = []
    for ch, name in ASVS_CHAPTERS.items():
        fs = chapters.get(ch, [])
        worst = max((x["score"] for x in fs), default=0)
        reqs = sorted({r for x in fs for r in x["asvs"]})
        asvs.append({"chapter": ch, "name": name, "issues": len(fs), "worst": worst, "requirements": reqs,
                     "status": "fail" if any(x["level"] in ("Critical", "High", "Medium") for x in fs)
                     else ("warn" if fs else "ok")})
    ok = sum(1 for a in asvs if a["status"] == "ok")
    return {"levels": levels, "owasp": {k: {"name": OWASP[k], "count": v} for k, v in owasp.items()},
            "risk": risk, "grade": grade(risk), "total": len(findings), "asvs": asvs,
            "asvs_pass_ratio": round(100 * ok / len(asvs)), **stats}


# ---------------------------------------------------------------- scan jobs
def run_job(scan_id, url, options, allowed_origin):
    job = JOBS[scan_id]

    def on_progress(pct, stage, msg):
        job.update(progress=min(99, pct), stage=stage, message=msg)

    def on_log(level, msg):
        job["logs"].append({"t": round(time.time() - job["t0"], 1), "level": level, "msg": msg})

    status, summary, findings = "failed", None, []
    try:
        sc = Scanner(url, options, ALLOW_LOCAL, allowed_origin, on_progress, on_log, job["cancel"])
        job["scanner"] = sc
        res = sc.run()
        findings = res.pop("findings")
        summary = summarise(findings, res)
        status = "cancelled" if res["cancelled"] and not findings and res["pages"] == 0 else "completed"
    except Exception as e:  # noqa: BLE001
        on_log("error", f"{type(e).__name__}: {e}")
        job["error"] = str(e)
    with db() as c:
        c.execute("UPDATE scan_run SET status=?, finished_at=?, summary=? WHERE scan_id=?",
                  (status, now(), json.dumps(summary) if summary else None, scan_id))
        for f in findings:
            c.execute("INSERT INTO finding(scan_id, data) VALUES(?,?)", (scan_id, json.dumps(f)))
    job.update(progress=100, status=status, summary=summary)


def load_scan(scan_id, with_findings=True):
    with db() as c:
        row = c.execute("SELECT * FROM scan_run WHERE scan_id=?", (scan_id,)).fetchone()
        if not row:
            return None
        d = {"id": row["scan_id"], "url": row["url"], "profile": row["profile"], "status": row["status"],
             "started_at": row["started_at"], "finished_at": row["finished_at"],
             "options": json.loads(row["options"] or "{}"),
             "summary": json.loads(row["summary"]) if row["summary"] else None}
        if with_findings:
            d["findings"] = [json.loads(r["data"]) for r in
                             c.execute("SELECT data FROM finding WHERE scan_id=? ORDER BY finding_id", (scan_id,))]
            for i, f in enumerate(d["findings"], 1):
                f["id"] = f"F-{i:03d}"
    return d


# ---------------------------------------------------------------- routes
@app.route("/")
def index():
    return send_from_directory("static", "index.html")


@app.get("/api/config")
def config():
    return jsonify(allow_local=ALLOW_LOCAL, profiles=PROFILES, demo_url=request.host_url.rstrip("/") + "/demo-target/",
                   checks=len(CHECKS))


@app.post("/api/scans")
def start_scan():
    body = request.get_json(silent=True) or {}
    if not body.get("consent"):
        return jsonify(error="You must confirm you own this target or have written permission to test it."), 400
    allowed_origin = request.environ.get("SERVER_PORT") and int(request.environ["SERVER_PORT"])
    try:
        url = validate_target((body.get("url") or "").strip(), ALLOW_LOCAL, allowed_origin)
    except TargetNotAllowed as e:
        return jsonify(error=str(e)), 400
    with LOCK:
        running = sum(1 for j in JOBS.values() if j.get("status") == "running")
        if running >= MAX_CONCURRENT:
            return jsonify(error="The server is busy with other scans. Try again in a minute."), 429
        scan_id = uuid.uuid4().hex[:10]
        options = {"profile": body.get("profile", "standard"), "modules": body.get("modules") or {}}
        JOBS[scan_id] = dict(status="running", progress=0, stage="Queued", message="", logs=[], t0=time.time(),
                             cancel=threading.Event(), url=url)
    p = urlparse(url)
    with db() as c:
        c.execute("INSERT OR IGNORE INTO target_app(url, auth_scope, created_at) VALUES(?,?,?)",
                  (f"{p.scheme}://{p.netloc}", "owner-declared", now()))
        tid = c.execute("SELECT target_id FROM target_app WHERE url=?", (f"{p.scheme}://{p.netloc}",)).fetchone()[0]
        c.execute("INSERT INTO scan_run(scan_id,target_id,url,profile,options,status,started_at,consent_ip,user_id) VALUES(?,?,?,?,?,?,?,?,?)",
                  (scan_id, tid, url, options["profile"], json.dumps(options), "running", now(), request.remote_addr, current_user_id()))
    threading.Thread(target=run_job, args=(scan_id, url, options, allowed_origin), daemon=True).start()
    return jsonify(id=scan_id), 202


@app.get("/api/scans/<scan_id>/status")
def scan_status(scan_id):
    job = JOBS.get(scan_id)
    since = int(request.args.get("since", 0))
    if job is None:
        s = load_scan(scan_id, with_findings=False)
        if not s:
            abort(404)
        return jsonify(status=s["status"], progress=100, stage="Done", logs=[], log_len=0)
    sc = job.get("scanner")
    return jsonify(status=job["status"], progress=job["progress"], stage=job["stage"], message=job["message"],
                   logs=job["logs"][since:], log_len=len(job["logs"]), error=job.get("error"),
                   findings_so_far=len(sc.findings) if sc else 0,
                   requests=sc.requests_made if sc else 0)


@app.post("/api/scans/<scan_id>/cancel")
def cancel(scan_id):
    job = JOBS.get(scan_id)
    if job:
        job["cancel"].set()
    return jsonify(ok=True)


@app.get("/api/scans")
def list_scans():
    uid = current_user_id()
    with db() as c:
        rows = c.execute(
            "SELECT scan_id,url,profile,status,started_at,summary FROM scan_run "
            "WHERE user_id=? ORDER BY started_at DESC LIMIT 50", (uid,)).fetchall()
    out = []
    for r in rows:
        s = json.loads(r["summary"]) if r["summary"] else None
        out.append({"id": r["scan_id"], "url": r["url"], "profile": r["profile"], "status": r["status"],
                    "started_at": r["started_at"],
                    "risk": s["risk"] if s else None, "grade": s["grade"] if s else None,
                    "total": s["total"] if s else None, "levels": s["levels"] if s else None})
    return jsonify(out)



@app.get("/api/scans/<scan_id>")
def get_scan(scan_id):
    s = load_scan(scan_id)
    if not s:
        abort(404)
    return jsonify(s)


@app.delete("/api/scans/<scan_id>")
def delete_scan(scan_id):
    with db() as c:
        c.execute("DELETE FROM finding WHERE scan_id=?", (scan_id,))
        c.execute("DELETE FROM scan_run WHERE scan_id=?", (scan_id,))
    JOBS.pop(scan_id, None)
    return jsonify(ok=True)


@app.get("/api/scans/<scan_id>/export.json")
def export_json(scan_id):
    s = load_scan(scan_id) or abort(404)
    return Response(json.dumps(s, indent=2), mimetype="application/json",
                    headers={"Content-Disposition": f"attachment; filename=scan-{scan_id}.json"})


@app.get("/api/scans/<scan_id>/export.csv")
def export_csv(scan_id):
    s = load_scan(scan_id) or abort(404)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["id", "severity", "score", "confidence", "title", "url", "parameter", "owasp", "cwe", "asvs", "remediation"])
    for f in s["findings"]:
        w.writerow([f["id"], f["level"], f["score"], f["confidence"], f["title"], f["url"], f["param"] or "",
                    OWASP[f["owasp"]], f["cwe"], " ".join(f["asvs"]), " | ".join(f["remediation"])])
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": f"attachment; filename=scan-{scan_id}.csv"})


@app.get("/api/scans/<scan_id>/report.html")
def report_html(scan_id):
    s = load_scan(scan_id) or abort(404)
    if not s["summary"]:
        abort(404)
    return render_template("report.html", s=s, OWASP=OWASP, generated=now())


if __name__ == "__main__":
    app.run(host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", "5000")), threaded=True)