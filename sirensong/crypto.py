"""Stateless signed tokens: canary tokens, PoW challenges, clearance cookies.

Everything is HMAC-SHA256 signed with a server secret so the server needs no
storage to validate them, and attackers cannot forge or enumerate them.
"""
from __future__ import annotations

import hashlib
import hmac
import time


def _sig(secret: bytes, msg: str, n: int = 16) -> str:
    return hmac.new(secret, msg.encode(), hashlib.sha256).hexdigest()[:n]


def client_hash(*parts: str) -> str:
    """Opaque client id. Never embeds the raw IP in anything sent to clients."""
    return hashlib.sha256("|".join(parts).encode()).hexdigest()[:16]


# --- Canary tokens --------------------------------------------------------
# Format: <cid>.<issued_ts>.<sig>. Carries the identity of the client the
# bait was served to, so a later hit attributes the *original* scraper even
# if the attacker rotates IPs or hands the loot to a different agent.

def make_canary(secret: bytes, cid: str, now: float | None = None) -> str:
    ts = str(int(now if now is not None else time.time()))
    return f"{cid}.{ts}.{_sig(secret, 'canary|' + cid + '|' + ts)}"


def verify_canary(secret: bytes, token: str) -> str | None:
    """Return the cid the canary was issued to, or None if forged/garbage."""
    try:
        cid, ts, sig = token.split(".")
    except ValueError:
        return None
    if hmac.compare_digest(sig, _sig(secret, "canary|" + cid + "|" + ts)):
        return cid
    return None


# --- Proof-of-work challenges ---------------------------------------------

def make_challenge(secret: bytes, cid: str, difficulty: int, ttl: int, now: float) -> str:
    exp = str(int(now) + ttl)
    body = f"{cid}.{exp}.{difficulty}"
    return f"{body}.{_sig(secret, 'pow|' + body)}"


def leading_zero_bits(digest: bytes) -> int:
    bits = 0
    for byte in digest:
        if byte == 0:
            bits += 8
            continue
        bits += 8 - byte.bit_length()
        break
    return bits


def verify_pow(secret: bytes, solution: str, cid: str, now: float) -> bool:
    """solution = '<challenge>:<counter>' as produced by the browser solver."""
    try:
        challenge, counter = solution.rsplit(":", 1)
        c_cid, exp, diff, sig = challenge.split(".")
        int(counter)
        exp_i, diff_i = int(exp), int(diff)
    except ValueError:
        return False
    body = f"{c_cid}.{exp}.{diff}"
    if not hmac.compare_digest(sig, _sig(secret, "pow|" + body)):
        return False
    if c_cid != cid or exp_i < now:
        return False
    digest = hashlib.sha256(f"{challenge}:{counter}".encode()).digest()
    return leading_zero_bits(digest) >= diff_i


def solve_pow(challenge: str) -> str:
    """Reference solver (used by tests; the browser uses the JS equivalent)."""
    diff = int(challenge.split(".")[2])
    n = 0
    while True:
        if leading_zero_bits(hashlib.sha256(f"{challenge}:{n}".encode()).digest()) >= diff:
            return f"{challenge}:{n}"
        n += 1


# --- Clearance cookies (issued after a solved challenge) ------------------

def make_clearance(secret: bytes, cid: str, ttl: int, now: float) -> str:
    exp = str(int(now) + ttl)
    return f"{exp}.{_sig(secret, 'clr|' + cid + '|' + exp)}"


def verify_clearance(secret: bytes, value: str, cid: str, now: float) -> bool:
    try:
        exp, sig = value.split(".")
        if int(exp) < now:
            return False
    except ValueError:
        return False
    return hmac.compare_digest(sig, _sig(secret, "clr|" + cid + "|" + exp))
