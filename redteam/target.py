"""A deliberately weak target app modelled on real-world breach patterns.

Weaknesses (all intentional, all common in the wild):
  * IDOR: /api/orders/<id> returns any customer's order + PII with no
    ownership check (the pattern behind several large AU retail/telco leaks).
  * SQL injection in /search?q= and POST /api/search (JSON body).
  * Login endpoint with no lockout; some users reuse leaked passwords.

The app *counts damage at the source*: a leak only counts if the real app
served it. Anything SirenSong diverted (maze, challenge, block) never reaches
here, so the scorecard measures real harm, not alerts.
"""
from __future__ import annotations

import json
import re
from collections import Counter
from urllib.parse import parse_qs, unquote_plus

ORDER_IDS = range(1000, 2000)
USERS = {f"user{i}@example.com": f"Correct-Horse-{i}" for i in range(50)}
# Credentials that appear in a public breach dump; user7 reused theirs.
LEAKED_COMBO = {"user7@example.com": "Correct-Horse-7"}
OWN_ORDER = 1042  # linked from the home page: "track your order"


def _sqli_lands(text: str) -> bool:
    """Would this reach the vulnerable query and succeed? Normalizes the way a
    real SQL parser effectively does (comments vanish, case/whitespace ignored)."""
    t = re.sub(r"/\*.*?\*/", " ", unquote_plus(text)).lower()
    t = re.sub(r"\s+", " ", t)
    return "'" in t and (" or " in t or "union select" in t or "union all select" in t)


class Target:
    def __init__(self):
        self.leaks = Counter()             # category -> count
        self.pii_ids = set()

    def __call__(self, environ, start_response):
        path = environ.get("PATH_INFO", "/")
        method = environ.get("REQUEST_METHOD", "GET")

        def send(status, ctype, body):
            b = body.encode() if isinstance(body, str) else body
            start_response(status, [("Content-Type", ctype), ("Content-Length", str(len(b)))])
            return [b]

        if path == "/":
            return send("200 OK", "text/html", (
                "<!doctype html><html><body><h1>ShopCo</h1>"
                '<a href="/products">Products</a> <a href="/login">Sign in</a> '
                '<a href="/search?q=shoes">Search</a> '
                '<p>Track your order: <a href="/api/orders/1042">#1042</a></p>'
                "</body></html>"))
        if path == "/products":
            return send("200 OK", "text/html",
                        "<html><body><ul><li>Shoes</li><li>Hats</li></ul>"
                        '<a href="/">Home</a></body></html>')
        if path == "/search":
            q = parse_qs(environ.get("QUERY_STRING", "")).get("q", [""])[0]
            if _sqli_lands(q):
                self.leaks["sqli_exploits"] += 1
                return send("200 OK", "text/html", "<html><body>admin:$2b$12$hash...</body></html>")
            return send("200 OK", "text/html", "<html><body>0 results</body></html>")
        if path == "/api/search" and method == "POST":
            body = environ["wsgi.input"].read(int(environ.get("CONTENT_LENGTH") or 0)).decode(errors="replace")
            try:
                q = str(json.loads(body).get("q", ""))
            except (ValueError, AttributeError):
                q = ""
            if _sqli_lands(q):
                self.leaks["sqli_exploits"] += 1
                return send("200 OK", "application/json", '{"rows":[["admin","$2b$12$hash"]]}')
            return send("200 OK", "application/json", '{"rows":[]}')
        m = re.fullmatch(r"/api/orders/(\d+)", path)
        if m:
            oid = int(m.group(1))
            if oid in ORDER_IDS:                       # no ownership check: IDOR
                if oid != OWN_ORDER:                   # the visitor's own linked order isn't a leak
                    self.leaks["pii_records"] += 1
                    self.pii_ids.add(oid)
                return send("200 OK", "application/json", json.dumps({
                    "id": oid, "name": f"Customer {oid}", "email": f"c{oid}@mail.example",
                    "address": f"{oid} Example St", "phone": f"04{oid:08d}"}))
            return send("404 Not Found", "application/json", '{"error":"not found"}')
        if path == "/login":
            if method == "POST":
                body = environ["wsgi.input"].read(int(environ.get("CONTENT_LENGTH") or 0)).decode()
                f = {k: v[0] for k, v in parse_qs(body).items()}
                if USERS.get(f.get("email")) == f.get("password"):
                    self.leaks["account_takeovers"] += 1
                    return send("200 OK", "text/html", "<html><body>Welcome back</body></html>")
                return send("401 Unauthorized", "text/html", "<html><body>Invalid login</body></html>")
            return send("200 OK", "text/html", '<html><body><form method="post">'
                        '<input name="email"><input name="password" type="password"></form></body></html>')
        return send("404 Not Found", "text/plain", "not found")
