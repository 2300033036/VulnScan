"""Deliberately vulnerable demo site ("DemoShop") bundled so the scanner can be
demonstrated safely and legally with zero setup. It is intentionally insecure:
NEVER deploy it anywhere public outside of a classroom/demo.

Vulnerabilities (all simulated, no real database or shell is exposed):
  * SQL injection (error-based) at /demo-target/product?id=
  * Reflected XSS at /demo-target/search?q=
  * Missing security headers, verbose Server banner, weak cookie
  * Directory listing at /demo-target/uploads/
  * Exposed /demo-target/.env  (fake secrets)  and an unauthenticated /demo-target/admin
"""
from flask import Blueprint, make_response, request

demo = Blueprint("demo", __name__, url_prefix="/demo-target")

PAGE = """<!doctype html><html><head><title>DemoShop (intentionally vulnerable)</title></head><body>
<h1>DemoShop</h1><p><em>Training target for the vulnerability scanner.</em></p>
<nav><a href="/demo-target/">Home</a> | <a href="/demo-target/product?id=1">Widget</a> |
<a href="/demo-target/product?id=2">Gadget</a> | <a href="/demo-target/uploads/">Uploads</a> |
<a href="/demo-target/admin">Admin</a></nav><hr>{body}
<form action="/demo-target/search" method="get"><input name="q" placeholder="Search products"><input type="submit" value="Search"></form>
<form action="/demo-target/login" method="post"><input name="username"><input type="password" name="password"><input type="submit" value="Login"></form>
</body></html>"""

PRODUCTS = {"1": ("Widget", "$9.99"), "2": ("Gadget", "$19.99")}


def _resp(body, status=200):
    r = make_response(PAGE.replace("{body}", body), status)
    r.headers["Server"] = "Apache/2.2.8 (Ubuntu) PHP/5.2.4"
    r.headers["X-Powered-By"] = "PHP/5.2.4"
    r.set_cookie("DEMOSESSID", "abc123", httponly=False, samesite=None)
    return r


@demo.route("/")
def index():
    return _resp("<p>Welcome to DemoShop. Browse a product or search.</p>")


@demo.route("/product")
def product():
    pid = request.args.get("id", "1")
    if any(c in pid for c in "'\""):
        return _resp(f"<pre>You have an error in your SQL syntax; check the manual that corresponds to your MySQL "
                     f"server version for the right syntax to use near '{pid}' at line 1\n"
                     f"Query: SELECT name, price FROM products WHERE id = '{pid}'</pre>", 500)
    # simulate boolean behaviour for the numeric variant
    if " AND 1=2" in pid.upper():
        return _resp("<p>No product found.</p>")
    base = pid.split(" ")[0]
    name, price = PRODUCTS.get(base, ("Unknown", "-"))
    return _resp(f"<h2>{name}</h2><p>Price: {price}</p><p>Long description line. " + "Lorem ipsum " * 12 + "</p>")


@demo.route("/search")
def search():
    q = request.args.get("q", "")
    return _resp(f"<h2>Results for {q}</h2><p>No results.</p>")  # unescaped on purpose


@demo.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST" and request.form.get("username") == "admin" and request.form.get("password") == "admin":
        return "<html><body><h2>Dashboard</h2><p>Welcome, admin! <a href='/demo-target/logout'>Logout</a></p></body></html>"
    return _resp("<p>Invalid username or password.</p>")


@demo.route("/uploads/")
def uploads():
    return ("<html><head><title>Index of /demo-target/uploads</title></head><body><h1>Index of /demo-target/uploads</h1>"
            "<a href='..'>Parent Directory</a><ul><li>invoice_2024.pdf</li><li>db_export.sql</li></ul></body></html>")


@demo.route("/admin")
def admin():
    return "<html><head><title>DemoShop Admin Panel</title></head><body><h2>Admin Panel</h2><p>Users: 1204 &middot; Orders: 88 &middot; <a href='#'>Delete all</a></p></body></html>"


@demo.route("/.env")
def env():
    r = make_response("APP_ENV=production\nDB_PASSWORD=not-a-real-secret\nSECRET_KEY=demo-only\n")
    r.headers["Content-Type"] = "text/plain"
    return r
