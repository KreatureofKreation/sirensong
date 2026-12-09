"""Redis-backed scorer: shared threat state across workers, hosts and regions.

Design
------
* **Append-only, no read-modify-write.** Threat events are written as
  timestamped entries in a sorted set; the decayed score is computed at
  read time as  Σ weight · 0.5^((now − ts) / half_life).  This equals the
  in-memory scorer's running decay, but every write is a single atomic
  ZADD, so concurrent workers never race and no Lua is needed.
* **One round trip per call.** Each method is a single pipeline (MULTI/EXEC).
* **Cluster-safe.** All keys for a client share the hash tag ``{cid}``, so
  they live on one slot and transactions work on Redis Cluster.
* **Self-cleaning.** Every key has a TTL and is trimmed by age and count, so
  an attacker spraying client ids can't grow memory without bound. Still set
  ``maxmemory`` + ``maxmemory-policy volatile-ttl`` on the instance.
* **Fail-open by default.** If Redis is down, requests are allowed (logged)
  rather than taking your site offline. Set ``fail_open=False`` to fail
  closed (challenge everyone) for high-security deployments.

Requires ``redis-py`` (pip install redis); any client with its API works.
"""
from __future__ import annotations

import json
import logging
import os

from .scoring import Config, behavior, decide

log = logging.getLogger("sirensong")


class RedisScorer:
    def __init__(self, client, cfg: Config | None = None, *, prefix: str = "sirensong:",
                 flag_ttl: int = 86_400, max_events: int = 200, fail_open: bool = True):
        self.r = client
        self.cfg = cfg or Config()
        self.prefix = prefix
        self.flag_ttl = flag_ttl
        self.max_events = max_events
        self.fail_open = fail_open
        # Events older than 10 half-lives contribute < 0.1% — drop them.
        self.event_horizon = self.cfg.half_life * 10

    def _k(self, cid: str, kind: str) -> str:
        return f"{self.prefix}{{{cid}}}:{kind}"

    @staticmethod
    def _nonce() -> str:
        return os.urandom(6).hex()  # keeps identical events distinct in the zset

    # ---- writes ---------------------------------------------------------
    def add_event(self, cid: str, weight: float, reason: str, now: float, flag: bool = False) -> None:
        ev = self._k(cid, "ev")
        try:
            p = self.r.pipeline(transaction=True)
            p.zadd(ev, {json.dumps([weight, reason, self._nonce()]): now})
            p.zremrangebyscore(ev, "-inf", now - self.event_horizon)
            p.zremrangebyrank(ev, 0, -(self.max_events + 1))
            p.expire(ev, int(self.event_horizon) + 1)
            if flag:
                p.set(self._k(cid, "flag"), reason, ex=self.flag_ttl)
            p.execute()
        except Exception as e:  # never let the security layer crash the app
            log.error(json.dumps({"sirensong": "redis-error", "op": "add_event", "err": str(e)}))

    def record(self, cid: str, path: str, status: int, now: float) -> None:
        win = self._k(cid, "win")
        try:
            p = self.r.pipeline(transaction=True)
            p.zadd(win, {json.dumps([path[:512], status, self._nonce()]): now})
            p.zremrangebyscore(win, "-inf", now - self.cfg.window_seconds)
            p.zremrangebyrank(win, 0, -(self.cfg.window_max + 1))
            p.expire(win, int(self.cfg.window_seconds) + 1)
            p.execute()
        except Exception as e:
            log.error(json.dumps({"sirensong": "redis-error", "op": "record", "err": str(e)}))

    def track(self, key: str, member: str | None, now: float, horizon: float,
              max_members: int = 1000) -> tuple[int, bool]:
        """Distinct-member counter over a time horizon. Returns (count, member_was_new)."""
        k = f"{self.prefix}{{{key}}}:t"
        try:
            p = self.r.pipeline(transaction=True)
            p.zremrangebyscore(k, "-inf", now - horizon)
            if member is not None:
                p.zadd(k, {member: now})
                p.zremrangebyrank(k, 0, -(max_members + 1))
            p.zcard(k)
            p.expire(k, int(horizon) + 1)
            res = p.execute()
            if member is None:
                return int(res[1]), False
            return int(res[3]), bool(res[1])
        except Exception as e:
            log.error(json.dumps({"sirensong": "redis-error", "op": "track", "err": str(e)}))
            return 0, True

    # ---- read -----------------------------------------------------------
    def assess(self, cid: str, environ: dict, now: float) -> tuple[float, str, list[str]]:
        try:
            p = self.r.pipeline(transaction=False)
            p.zrangebyscore(self._k(cid, "ev"), now - self.event_horizon, "+inf", withscores=True)
            p.zrangebyscore(self._k(cid, "win"), now - self.cfg.window_seconds, "+inf", withscores=True)
            p.get(self._k(cid, "flag"))
            events, window, flag = p.execute()
        except Exception as e:
            log.error(json.dumps({"sirensong": "redis-error", "op": "assess", "err": str(e)}))
            return (0.0, "allow", ["redis-unavailable"]) if self.fail_open \
                else (self.cfg.challenge_at, "challenge", ["redis-unavailable"])

        ev_score, reasons = 0.0, []
        for member, ts in events:
            weight, reason, _ = json.loads(member)
            ev_score += weight * 0.5 ** (max(0.0, now - ts) / self.cfg.half_life)
            reasons.append(reason)
        win = []
        for member, ts in window:
            path, status, _ = json.loads(member)
            win.append((ts, path, status))
        beh, why = behavior(self.cfg, win, environ)
        score = ev_score + beh
        return score, decide(self.cfg, score, flag is not None), reasons[-5:] + why
