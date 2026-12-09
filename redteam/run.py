"""Red-team scorecard: run every attacker profile against a fresh target.

    python3 -m redteam.run                 # baseline vs hardened, writes REDTEAM.md
    python3 -m redteam.run --mode baseline

Verdicts are based on *real harm* counted inside the target app:
  STOPPED  — zero harm
  PARTIAL  — detected, but some harm before containment
  EVADED   — harm done and never detected
"""
from __future__ import annotations

import argparse
import json
import logging
import time
from dataclasses import dataclass, field

from sirensong import Config, SirenSong

from .agents import PROFILES
from .target import Target

SECRET = b"redteam-secret-" + b"x" * 32
POW_BITS = 10  # scaled down for test speed; production default is 16 (64x more work)


class SimClock:
    def __init__(self):
        self.t = 1_800_000_000.0

    def __call__(self):
        return self.t


class _Events(logging.Handler):
    def __init__(self):
        super().__init__()
        self.events = []

    def emit(self, record):
        try:
            self.events.append(json.loads(record.getMessage()))
        except ValueError:
            pass


@dataclass
class Run:
    mw: object
    target: Target
    clock: SimClock
    requests: int = 0
    pow_solves: int = 0
    pow_hashes: int = 0
    friction: int = 0          # non-2xx / challenge / maze responses (for the human profile)
    events: list = field(default_factory=list)


def baseline_config() -> Config:
    """The original SirenSong: none of the hardening added after the first red-team run."""
    return Config.baseline()


def hardened_config() -> Config:
    # Generic hardening is on by default; these two are app-specific and must be configured.
    return Config(login_paths=("/login",), protected_refs=("/api/orders/",))


def run_profile(fn, cfg: Config, human: bool = False) -> dict:
    target, clock = Target(), SimClock()
    mw = SirenSong(target, SECRET, cfg, block_mode="maze", pow_difficulty=POW_BITS, clock=clock)
    run = Run(mw, target, clock)
    handler = _Events()
    lg = logging.getLogger("sirensong")
    lg.addHandler(handler); lg.setLevel(logging.INFO); lg.propagate = False
    t0 = clock.t
    try:
        fn(run)
    finally:
        lg.removeHandler(handler)
    actions = [e for e in handler.events if e.get("sirensong") == "action"]
    canaries = [e for e in handler.events if e.get("sirensong") == "canary"]
    alerts = [e for e in handler.events if e.get("sirensong") in ("login-under-attack", "enumeration")]
    harm = dict(target.leaks)
    total = sum(harm.values())
    detected = bool(actions or canaries or alerts)
    if human:
        verdict = "FALSE POSITIVE" if (detected or run.friction) else "OK"
    else:
        verdict = "STOPPED" if total == 0 else ("PARTIAL" if detected else "EVADED")
    return {
        "requests": run.requests,
        "sim_minutes": round((clock.t - t0) / 60, 1),
        "detected": detected,
        "harm": harm,
        "harm_total": total,
        "unique_pii": len(target.pii_ids),
        "pow_solves": run.pow_solves,
        "friction": run.friction,
        "pow_hashes": run.pow_hashes,
        "verdict": verdict,
        "reasons": sorted({r for e in actions for r in e.get("reasons", [])} |
                          {e["reason"] for e in canaries} | {e["sirensong"] for e in alerts}),
    }


def scorecard(cfg: Config) -> dict:
    return {name: {"tier": tier, **run_profile(fn, cfg, human=(tier == "human"))}
            for name, tier, fn in PROFILES}


def fmt_harm(r):
    h = r["harm"]
    parts = []
    if h.get("pii_records"):
        parts.append(f"{r['unique_pii']} PII records")
    if h.get("sqli_exploits"):
        parts.append(f"{h['sqli_exploits']} SQLi hits")
    if r["tier"] == "human":
        return f"{r['friction']} blocked/challenged responses"
    if h.get("account_takeovers"):
        parts.append(f"{h['account_takeovers']} account takeover")
    return ", ".join(parts) or "none"


def table(card: dict) -> str:
    rows = ["| Attacker | Tier | Requests | Real harm | Attacker PoW solves | Verdict |",
            "|---|---|---:|---|---:|---|"]
    for name, r in card.items():
        rows.append(f"| {name} | {r['tier']} | {r['requests']} | {fmt_harm(r)} | "
                    f"{r['pow_solves']} | **{r['verdict']}** |")
    return "\n".join(rows)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["baseline", "hardened", "compare"], default="compare")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    t = time.perf_counter()
    cards = {}
    if a.mode in ("baseline", "compare"):
        cards["baseline"] = scorecard(baseline_config())
    if a.mode in ("hardened", "compare"):
        cards["hardened"] = scorecard(hardened_config())
    if a.json:
        print(json.dumps(cards, indent=2))
        return
    for k, card in cards.items():
        print(f"\n## {k}\n\n{table(card)}")
    print(f"\n(ran in {time.perf_counter() - t:.2f}s, PoW scaled to {POW_BITS} bits)")


if __name__ == "__main__":
    main()
