"""SirenSong WSGI middleware — wrap any WSGI app (Flask, Django, ...)."""
from __future__ import annotations

import io
import json
import logging
import os
import re
import time
from http.cookies import SimpleCookie
from typing import Callable

from . import crypto
from .deception import Deception
from .refs import RefGuard
from .scoring import Config, Scorer, attack_signatures

log = logging.getLogger("sirensong")

POW_COOKIE = "__sirensong_pow"
CLR_COOKIE = "__sirensong_clr"
SID_COOKIE = "__sirensong_sid"
_NUMERIC_SEG = re.compile(r"/(\d{2,})(?=/|$)")

CHALLENGE_PAGE = """<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Checking your browser</title>
<style>body{{font:16px system-ui,sans-serif;display:grid;place-items:center;min-height:90vh;color:#333}}</style>
</head><body><div><p>Verifying your connection&hellip;</p><noscript>JavaScript is required.</noscript></div>
<script>(async()=>{{const c="{challenge}",d={difficulty},e=new TextEncoder();
const lz=h=>{{let b=0;for(const x of h){{if(x===0){{b+=8;continue}}b+=Math.clz32(x)-24;break}}return b}};
for(let n=0;;n++){{const h=new Uint8Array(await crypto.subtle.digest("SHA-256",e.encode(c+":"+n)));
if(lz(h)>=d){{document.cookie="{cookie}="+c+":"+n+";path=/;max-age=300;SameSite=Lax";location.reload();return}}}}}})();</script>
</body></html>"""


class SirenSong:
    def __init__(self, app, secret: bytes, cfg: Config | None = None, *,
                 block_mode: str = "maze",            # "maze" (silent) or "403"
                 pow_difficulty: int = 16,             # ~65k hashes avg; raise for heavier cost
                 clearance_ttl: int = 1800,
                 trust_proxy_hops: int = 0,            # set >0 only behind your own proxies
                 client_id: Callable[[dict], str] | None = None,
                 scorer=None,                          # e.g. RedisScorer(redis_client, cfg)
                 clock: Callable[[], float] = time.time):
        if len(secret) < 32:
            raise ValueError("secret must be >= 32 bytes of randomness")
        self.app = app
        self.secret = secret
        self.scorer = scorer or Scorer(cfg or Config())
        self.cfg = self.scorer.cfg
        self.clock = clock
        self.dec = Deception(secret)
        self.refs = RefGuard(secret, self.cfg.protected_refs) if self.cfg.protected_refs else None
        self.block_mode = block_mode
        self.pow_difficulty = pow_difficulty
        self.clearance_ttl = clearance_ttl
        self.trust_proxy_hops = trust_proxy_hops
        self._client_id = client_id or self._default_client_id

    # ---- identity -------------------------------------------------------
    def _default_client_id(self, environ: dict) -> str:
        ip = environ.get("REMOTE_ADDR", "")
        if self.trust_proxy_hops:
            hops = [h.strip() for h in environ.get("HTTP_X_FORWARDED_FOR", "").split(",") if h.strip()]
            if len(hops) >= self.trust_proxy_hops:
                ip = hops[-self.trust_proxy_hops]
        return crypto.client_hash(ip)

    def _session(self, cookies) -> tuple[str, list]:
        """Signed random session id for binding object refs. Issued if absent/invalid."""
        c = cookies.get(SID_COOKIE)
        if c:
            sid, _, sig = c.value.partition(".")
            if sig and crypto.verify_canary(self.secret, f"{sid}.0.{sig}") == sid:
                return sid, []
        sid = os.urandom(8).hex()
        sig = crypto.make_canary(self.secret, sid, 0).split(".")[2]
        return sid, [("Set-Cookie", f"{SID_COOKIE}={sid}.{sig}; Path=/; HttpOnly; Secure; SameSite=Lax")]

    # ---- helpers --------------------------------------------------------
    def _event(self, kind: str, cid: str, now: float, **kw) -> None:
        log.warning(json.dumps({"sirensong": kind, "cid": cid, "ts": round(now, 3), **kw}))

    def _respond(self, start_response, status: str, ctype: str, body: bytes, extra=()):
        start_response(status, [("Content-Type", ctype), ("Content-Length", str(len(body))),
                                ("Cache-Control", "no-store"), *extra])
        return [body]

    def _maze(self, environ, start_response, cid, now):
        ctype, body = self.dec.maze_page(environ.get("PATH_INFO", "/"), cid, now)
        return self._respond(start_response, "200 OK", ctype, body)

    def _burn(self, cid: str, now: float, reason: str, origin: str | None) -> None:
        """Canary tripped: flag requester, and the client the bait was issued to."""
        self.scorer.add_event(cid, self.cfg.w_canary, reason, now, flag=True)
        if origin and origin != cid:
            self.scorer.add_event(origin, self.cfg.w_canary, reason + "-attributed", now, flag=True)
        self._event("canary", cid, now, reason=reason, bait_issued_to=origin)

    def _read_body(self, environ) -> str:
        if environ.get("REQUEST_METHOD", "GET") not in ("POST", "PUT", "PATCH", "DELETE"):
            return ""
        try:
            n = int(environ.get("CONTENT_LENGTH") or 0)
        except ValueError:
            return ""
        if n <= 0 or n > self.cfg.max_body:
            return ""
        raw = environ["wsgi.input"].read(n)
        environ["wsgi.input"] = io.BytesIO(raw)   # let the app read it again
        return raw.decode("utf-8", errors="replace")

    def _challenge(self, start_response, cid, now, difficulty):
        ch = crypto.make_challenge(self.secret, cid, difficulty, 300, now)
        page = CHALLENGE_PAGE.format(challenge=ch, difficulty=difficulty, cookie=POW_COOKIE)
        return self._respond(start_response, "429 Too Many Requests", "text/html; charset=utf-8", page.encode())

    # ---- main -----------------------------------------------------------
    def __call__(self, environ, start_response):
        cfg = self.cfg
        now = self.clock()
        cid = self._client_id(environ)
        path = environ.get("PATH_INFO", "/") or "/"
        query = environ.get("QUERY_STRING", "")
        method = environ.get("REQUEST_METHOD", "GET")
        cookies = SimpleCookie()
        try:
            cookies.load(environ.get("HTTP_COOKIE", ""))
        except Exception:
            pass

        # 1. Trap URL: only reachable by following hidden bait / ignoring robots.txt.
        origin = self.dec.parse_trap_path(path)
        if origin is not None:
            self._burn(cid, now, "trap-path", origin or None)
            self.scorer.record(cid, path, 200, now)
            return self._maze(environ, start_response, cid, now)

        # 2. Canary credential replayed anywhere in the request.
        body = self._read_body(environ) if cfg.inspect_body else ""
        haystack = " ".join([query, environ.get("HTTP_AUTHORIZATION", ""),
                             environ.get("HTTP_X_API_KEY", ""), environ.get("HTTP_COOKIE", ""), body])
        for origin in self.dec.find_canary_keys(haystack):
            self._burn(cid, now, "canary-credential-used", origin)

        # 3. Exploit payloads (URL + body, de-obfuscated when hardened).
        sigs = attack_signatures(path, query, body, normalize=cfg.normalize_payloads)
        if sigs:
            w = min(cfg.w_attack * len(sigs), cfg.w_attack_cap)
            self.scorer.add_event(cid, w, "attack:" + ",".join(sigs), now)
            self._event("attack-payload", cid, now, path=path, sigs=sigs)

        # 4. Object-reference guard (anti-IDOR) and enumeration tracking.
        sid, set_cookie = (self._session(cookies) if self.refs else (None, []))
        ref_problem = None
        if self.refs:
            app_path, ref_problem = self.refs.resolve_in(path, sid)
            if ref_problem:
                weight = cfg.w_raw_ref if ref_problem == "raw-object-id" else cfg.w_raw_ref * 2
                self.scorer.add_event(cid, weight, ref_problem, now)
            else:
                environ["PATH_INFO"] = app_path
        if cfg.enum_threshold and not ref_problem:
            ids = _NUMERIC_SEG.findall(path)
            if ids:
                tmpl = _NUMERIC_SEG.sub("/{id}", path)
                n, new = self.scorer.track(f"enum|{cid}|{tmpl}", ids[-1], now, cfg.enum_horizon)
                if new and n >= cfg.enum_threshold and (n - cfg.enum_threshold) % 10 == 0:
                    self.scorer.add_event(cid, cfg.w_enum, "id-enumeration", now)
                    self._event("enumeration", cid, now, route=tmpl, distinct_ids=n)

        # 5. Login under attack? (site-wide failure spike => fresh PoW per attempt)
        is_login = method == "POST" and path in cfg.login_paths
        under_attack = False
        if is_login:
            fails, _ = self.scorer.track("authfail|global", None, now, cfg.authfail_horizon)
            under_attack = fails >= cfg.authfail_global

        score, action, reasons = self.scorer.assess(cid, environ, now)
        if sigs and cfg.drop_payloads and action in ("allow", "challenge"):
            action, reasons = "deceive", reasons + ["payload-dropped"]
        if action != "allow":
            self._event("action", cid, now, action=action, score=round(score, 1), reasons=reasons)

        # 6. Enforce.
        if action == "block":
            self.scorer.record(cid, path, 403, now)
            if self.block_mode == "403":
                return self._respond(start_response, "403 Forbidden", "text/plain", b"Forbidden")
            return self._maze(environ, start_response, cid, now)
        if action == "deceive":
            self.scorer.record(cid, path, 200, now)
            return self._maze(environ, start_response, cid, now)
        if ref_problem:
            self.scorer.record(cid, path, 404, now)
            return self._respond(start_response, "404 Not Found", "application/json",
                                 b'{"error":"not found"}', set_cookie)

        if under_attack:
            need = self.pow_difficulty + cfg.attack_pow_extra_bits
            pow_ = cookies.get(POW_COOKIE)
            ok = False
            if pow_ and crypto.verify_pow(self.secret, pow_.value, cid, now):
                bits = int(pow_.value.split(".")[2])
                _, fresh = self.scorer.track("powused", pow_.value, now, 600, max_members=100_000)
                ok = bits >= need and fresh
            if not ok:
                self.scorer.record(cid, path, 429, now)
                self._event("login-under-attack", cid, now)
                return self._challenge(start_response, cid, now, need)
        elif action == "challenge":
            clr = cookies.get(CLR_COOKIE)
            pow_ = cookies.get(POW_COOKIE)
            if clr and crypto.verify_clearance(self.secret, clr.value, cid, now):
                pass
            elif pow_ and crypto.verify_pow(self.secret, pow_.value, cid, now):
                value = crypto.make_clearance(self.secret, cid, self.clearance_ttl, now)
                set_cookie = set_cookie + [("Set-Cookie", f"{CLR_COOKIE}={value}; Path=/; "
                                            f"Max-Age={self.clearance_ttl}; HttpOnly; Secure; SameSite=Lax")]
                self._event("challenge-solved", cid, now)
            else:
                self.scorer.record(cid, path, 429, now)
                return self._challenge(start_response, cid, now, self.pow_difficulty)

        # 7. Pass through: inject bait, rewrite object refs, learn from the result.
        status, resp = self._passthrough(environ, start_response, cid, path, now, set_cookie, sid)
        if is_login and status in (401, 403):
            self.scorer.add_event(cid, cfg.w_authfail, "auth-failure", now)
            self.scorer.track("authfail|global", os.urandom(6).hex(), now, cfg.authfail_horizon,
                              max_members=100_000)
        return resp

    def _passthrough(self, environ, start_response, cid, path, now, set_cookie, sid):
        captured = {}

        def sr(status, headers, exc_info=None):
            captured["status"], captured["headers"] = status, list(headers) + set_cookie
            return lambda data: None  # legacy write() unsupported for rewritten bodies

        result = self.app(environ, sr)
        status = captured.get("status", "500 Internal Server Error")
        headers = captured.get("headers", [])
        code = int(status.split()[0])
        hdr = {k.lower(): v for k, v in headers}
        self.scorer.record(cid, path, code, now)

        ctype = hdr.get("content-type", "")
        plain = "content-encoding" not in hdr and code == 200
        is_html = plain and ctype.startswith("text/html")
        is_json = plain and ctype.startswith("application/json")
        if path == "/robots.txt":
            rewrite = "robots"
        elif is_html or (is_json and self.refs):
            rewrite = "body"
        else:
            start_response(status, headers)
            return code, result

        try:
            body = b"".join(result)
        finally:
            if hasattr(result, "close"):
                result.close()
        if rewrite == "robots":
            if code != 200:
                status, body = "200 OK", b""
                headers = [("Content-Type", "text/plain")] + set_cookie
            body = body.rstrip(b"\n")
            body = (body + b"\n\n" if body else b"") + self.dec.robots_lines().encode()
        else:
            if self.refs:
                body = self.refs.rewrite_out(body, sid)
            if is_html:
                body = self.dec.inject(body, cid, now)
        headers = [(k, v) for k, v in headers if k.lower() != "content-length"]
        headers.append(("Content-Length", str(len(body))))
        start_response(status, headers)
        return code, [body]
