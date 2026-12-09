"""Run: SIRENSONG_SECRET=$(python3 -c 'import secrets;print(secrets.token_hex(32))') python3 demo_app.py"""
import logging
import os
from wsgiref.simple_server import make_server

from sirensong import SirenSong


def app(environ, start_response):
    if environ["PATH_INFO"] == "/":
        body = b"<!doctype html><html><body><h1>Acme Portal</h1><p>Welcome.</p></body></html>"
        start_response("200 OK", [("Content-Type", "text/html"), ("Content-Length", str(len(body)))])
        return [body]
    start_response("404 Not Found", [("Content-Type", "text/plain")])
    return [b"not found"]


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    secret = os.environ.get("SIRENSONG_SECRET", "").encode()
    if len(secret) < 32:
        raise SystemExit("Set SIRENSONG_SECRET to >= 32 random characters")
    print("http://127.0.0.1:8000  (view source to see the bait; try /robots.txt)")
    make_server("127.0.0.1", 8000, SirenSong(app, secret)).serve_forever()
