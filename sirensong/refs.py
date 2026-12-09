"""Opaque, session-bound object references: a moving-target defense against IDOR.

AI agents, and the people driving them, find IDOR by swapping an id in a URL
(/api/orders/1042 -> 1043). This module rewrites every id the app *emits* under
a protected prefix into a token that is:

  * bound to the visitor's session: useless to another session, IP or agent;
  * unforgeable: HMAC-signed, so raw or guessed ids are rejected;
  * opaque: the numeric id is masked, so the id space can't be mapped.

Result: a client can only reach objects the server actually linked to *it*.
Enumeration fails no matter how many IPs or agents it is spread across.

This is a compensating control. Fix the missing ownership check in the app too.
Limits: links built client-side from raw ids (some SPAs) must instead use the
URLs the API returns.
"""
from __future__ import annotations

import hashlib
import hmac
import re


class RefGuard:
    def __init__(self, secret: bytes, prefixes: tuple[str, ...]):
        self.secret = secret
        self.prefixes = prefixes
        alt = "|".join(re.escape(p) for p in prefixes)
        self._raw_out = re.compile(rf"({alt})(\d+)\b".encode())
        self._in_tok = re.compile(rf"^({alt})~([0-9a-f]{{16}})([0-9a-f]{{16}})(/.*)?$")
        self._in_raw = re.compile(rf"^({alt})(\d+)(/.*)?$")

    def _pad(self, sid: str, prefix: str) -> int:
        return int.from_bytes(hmac.new(self.secret, f"pad|{sid}|{prefix}".encode(),
                                       hashlib.sha256).digest()[:8], "big")

    def _mac(self, sid: str, prefix: str, oid: int) -> str:
        return hmac.new(self.secret, f"ref|{sid}|{prefix}|{oid}".encode(),
                        hashlib.sha256).hexdigest()[:16]

    def encode(self, sid: str, prefix: str, oid: int) -> str:
        return f"~{(oid ^ self._pad(sid, prefix)):016x}{self._mac(sid, prefix, oid)}"

    def rewrite_out(self, body: bytes, sid: str) -> bytes:
        def sub(m):
            prefix, oid = m.group(1).decode(), int(m.group(2))
            if oid >= 2 ** 64:
                return m.group(0)
            return (prefix + self.encode(sid, prefix, oid)).encode()
        return self._raw_out.sub(sub, body)

    def resolve_in(self, path: str, sid: str) -> tuple[str, str | None]:
        """Return (path_for_app, problem). problem ∈ None | 'raw-object-id' | 'forged-ref'."""
        m = self._in_tok.match(path)
        if m:
            prefix, masked, mac, rest = m.group(1), m.group(2), m.group(3), m.group(4) or ""
            oid = int(masked, 16) ^ self._pad(sid, prefix)
            if hmac.compare_digest(mac, self._mac(sid, prefix, oid)):
                return f"{prefix}{oid}{rest}", None
            return path, "forged-ref"
        if self._in_raw.match(path):
            return path, "raw-object-id"
        return path, None
