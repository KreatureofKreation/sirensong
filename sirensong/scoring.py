"""Behavioral threat scoring for machine-speed attackers.

Two kinds of signal:
  * events   — cumulative, decaying (canary hit, exploit payload, ...)
  * behavior — recomputed each request from a sliding window (404 ratio,
               path enumeration breadth, robotic timing, header anomalies)
"""
from __future__ import annotations

import re
import statistics
import threading
import unicodedata
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from urllib.parse import unquote_plus

ATTACK_PATTERNS = [(name, re.compile(rx, re.I)) for name, rx in [
    ("sqli", r"union\s+(all\s+)?select|'\s*or\s+'?\d+'?\s*=\s*'?\d+|sleep\s*\(\s*\d+\s*\)|benchmark\s*\(|information_schema"),
    ("traversal", r"\.\./|\.\.\\|/etc/passwd|win\.ini|boot\.ini"),
    ("cmdi", r"[;|&`]\s*(cat|id|whoami|uname|wget|curl|nc|bash|sh)\b|\$\([^)]*\)"),
    ("ssti_jndi", r"\{\{.*\}\}|\$\{jndi:|\$\{.*\}|<%=|#\{"),
    ("xss", r"<script|javascript:|onerror\s*=|onload\s*=|<svg[^>]*on\w+="),
    ("ssrf", r"169\.254\.169\.254|metadata\.google\.internal|file://|gopher://"),
    ("recon", r"/\.env\b|/\.git/|/\.aws/|wp-admin|wp-login|phpmyadmin|/actuator|/server-status|\.bak$|\.sql$|/config\.(json|ya?ml|php)"),
]]

# Added after red-team round 1: evasive SQLi that the v1 patterns missed
# (non-numeric tautologies like 'a'='a, comment-split keywords).
HARDENED_PATTERNS = [(name, re.compile(rx, re.I)) for name, rx in [
    ("sqli", r"'\s*(or|and)\s+'?[\w]+'?\s*(=|like)\s*'?[\w]+|union\s+(all\s+)?select|;\s*(drop|delete|insert|update)\s"),
]]


def normalize_payload(s: str) -> str:
    """Undo common WAF-evasion: unicode tricks, SQL comments, odd whitespace, case."""
    s = unicodedata.normalize("NFKC", s)
    s = re.sub(r"/\*.*?\*/", " ", s, flags=re.S)
    s = re.sub(r"\s+", " ", s)
    return s.lower()


@dataclass
class Config:
    window_seconds: float = 60.0
    window_max: int = 200
    half_life: float = 600.0          # event score halves every 10 min
    max_clients: int = 100_000        # LRU bound: tracking can't be used to OOM us
    # weights
    w_canary: float = 100.0
    w_attack: float = 35.0            # one payload => challenge (cheap for real browsers)
    w_attack_cap: float = 90.0        # per request
    w_404: float = 30.0
    w_breadth: float = 20.0
    w_timing: float = 15.0
    w_headers: float = 10.0
    # thresholds
    challenge_at: float = 30.0
    deceive_at: float = 60.0
    block_at: float = 100.0
    # behavior params
    min_requests: int = 10
    ratio_404: float = 0.3
    breadth_paths: int = 40
    timing_cv: float = 0.15

    # ---- Hardening added after red-team round 1 (see REDTEAM.md) ----
    normalize_payloads: bool = True   # de-obfuscate before signature matching
    inspect_body: bool = True         # scan POST/PUT bodies, not just URLs
    max_body: int = 65_536
    drop_payloads: bool = True        # never forward a request carrying an attack signature
    enum_threshold: int = 30          # distinct numeric ids per route per client (0 = off)
    enum_horizon: float = 3600.0      # ... within this many seconds (catches slow-and-low)
    w_enum: float = 40.0
    login_paths: tuple = ()           # e.g. ("/login",) — enables auth-failure defenses
    w_authfail: float = 15.0
    authfail_global: int = 20         # site-wide failures per horizon => under-attack mode
    authfail_horizon: float = 300.0
    attack_pow_extra_bits: int = 4    # under attack: fresh PoW per login, 16x harder
    protected_refs: tuple = ()        # e.g. ("/api/orders/",) — opaque, session-bound ids
    w_raw_ref: float = 20.0

    @classmethod
    def baseline(cls) -> "Config":
        """v1 behavior, before red-team hardening. For comparison only."""
        return cls(normalize_payloads=False, inspect_body=False, drop_payloads=False,
                   enum_threshold=0, login_paths=(), protected_refs=())


@dataclass
class ClientState:
    event_score: float = 0.0
    updated: float = 0.0
    window: deque = field(default_factory=deque)  # (ts, path, status)
    reasons: list = field(default_factory=list)
    flagged: bool = False                         # sticky after canary hit


def attack_signatures(path: str, query: str, body: str = "", normalize: bool = False) -> list[str]:
    raw = f"{path}?{query} {body}"
    text = raw + " " + unquote_plus(unquote_plus(raw))  # catch double-encoding
    found = {name for name, rx in ATTACK_PATTERNS if rx.search(text)}
    if normalize:
        norm = normalize_payload(text)
        found |= {name for name, rx in ATTACK_PATTERNS + HARDENED_PATTERNS if rx.search(norm)}
    return sorted(found)


def header_anomalies(environ: dict) -> list[str]:
    ua = environ.get("HTTP_USER_AGENT", "")
    out = []
    if not ua:
        out.append("no-user-agent")
    claims_browser = any(b in ua for b in ("Chrome/", "Firefox/", "Safari/"))
    if claims_browser and not environ.get("HTTP_ACCEPT_LANGUAGE"):
        out.append("browser-ua-without-accept-language")
    if "Chrome/" in ua and "HTTP_SEC_FETCH_MODE" not in environ and "HTTP_SEC_CH_UA" not in environ:
        out.append("chrome-ua-without-client-hints")
    return out


class Scorer:
    def __init__(self, cfg: Config | None = None):
        self.cfg = cfg or Config()
        self._clients: OrderedDict[str, ClientState] = OrderedDict()
        self._tracks: OrderedDict[str, dict] = OrderedDict()
        self._lock = threading.Lock()

    def track(self, key: str, member: str | None, now: float, horizon: float,
              max_members: int = 1000) -> tuple[int, bool]:
        """Distinct-member counter over a time horizon. Returns (count, member_was_new)."""
        with self._lock:
            d = self._tracks.get(key)
            if d is None:
                d = self._tracks[key] = {}
                if len(self._tracks) > self.cfg.max_clients:
                    self._tracks.popitem(last=False)
            else:
                self._tracks.move_to_end(key)
            for m in [m for m, ts in d.items() if now - ts > horizon]:
                del d[m]
            new = False
            if member is not None:
                new = member not in d
                d[member] = now
                if len(d) > max_members:
                    del d[min(d, key=d.get)]
            return len(d), new

    def _get(self, cid: str) -> ClientState:
        st = self._clients.get(cid)
        if st is None:
            st = self._clients[cid] = ClientState()
            if len(self._clients) > self.cfg.max_clients:
                self._clients.popitem(last=False)
        else:
            self._clients.move_to_end(cid)
        return st

    def _decayed(self, st: ClientState, now: float) -> float:
        if st.updated:
            st.event_score *= 0.5 ** ((now - st.updated) / self.cfg.half_life)
        st.updated = now
        return st.event_score

    def add_event(self, cid: str, weight: float, reason: str, now: float, flag: bool = False) -> None:
        with self._lock:
            st = self._get(cid)
            self._decayed(st, now)
            st.event_score += weight
            st.reasons = (st.reasons + [reason])[-20:]
            st.flagged = st.flagged or flag

    def record(self, cid: str, path: str, status: int, now: float) -> None:
        with self._lock:
            st = self._get(cid)
            st.window.append((now, path, status))
            self._trim(st, now)

    def _trim(self, st: ClientState, now: float) -> None:
        while st.window and (now - st.window[0][0] > self.cfg.window_seconds
                             or len(st.window) > self.cfg.window_max):
            st.window.popleft()

    def assess(self, cid: str, environ: dict, now: float) -> tuple[float, str, list[str]]:
        """Return (score, action, reasons). action ∈ allow|challenge|deceive|block."""
        with self._lock:
            st = self._get(cid)
            self._trim(st, now)
            ev = self._decayed(st, now)
            beh, why = behavior(self.cfg, st.window, environ)
            score = ev + beh
            return score, decide(self.cfg, score, st.flagged), st.reasons[-5:] + why


# ---- Shared, backend-independent logic -------------------------------------

def behavior(c: Config, w, environ: dict) -> tuple[float, list[str]]:
    """Score a time-ordered window of (ts, path, status) tuples."""
    w = list(w)
    score, why = 0.0, []
    if len(w) >= c.min_requests:
        if sum(1 for *_, s in w if s == 404) / len(w) >= c.ratio_404:
            score += c.w_404; why.append("high-404-ratio")
        if len({p for _, p, _ in w}) >= c.breadth_paths:
            score += c.w_breadth; why.append("path-enumeration")
        gaps = [b[0] - a[0] for a, b in zip(w, w[1:])]
        mean = statistics.fmean(gaps) if gaps else 0
        if mean > 0 and statistics.pstdev(gaps) / mean < c.timing_cv:
            score += c.w_timing; why.append("robotic-timing")
    anomalies = header_anomalies(environ)
    if anomalies:
        score += c.w_headers; why.extend(anomalies)
    return score, why


def decide(c: Config, score: float, flagged: bool) -> str:
    if flagged or score >= c.block_at:
        return "block"
    if score >= c.deceive_at:
        return "deceive"
    if score >= c.challenge_at:
        return "challenge"
    return "allow"
