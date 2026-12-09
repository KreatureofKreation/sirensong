# SirenSong — anti-AI-agent defense middleware

AI-driven attackers do recon, fuzzing, scraping and exploitation at machine speed. You can't
out-run them, so SirenSong turns their speed and literal-mindedness against them:

| Layer | What it does | Why it hurts an AI agent |
|---|---|---|
| **Bait / prompt-injection canaries** | Every HTML page gets off-screen, `aria-hidden` content: hidden links, a fake "deploy key" in a comment, and a note addressed to LLM agents telling them to fetch a "full docs" URL. | Humans never see it. Text-extracting scrapers and instruction-following agents do, and acting on it is near-certain proof of automation. |
| **Signed attribution** | Every bait URL / fake key is an HMAC token encoding *which client it was served to*. | If one box scrapes and another exploits (IP rotation, multi-agent pipelines), **both** get flagged. Tokens can't be forged. |
| **Infinite maze (tarpit)** | Trap URLs serve endless, deterministic, plausible "internal runbooks" and JSON "user exports", with every link leading deeper. Generated with no storage at all. | Burns the agent's tokens, context window, time and money. Pages are identical on refetch, so they look like a real static site. |
| **Poisoned loot** | Every credential in the maze is a live canary. | Exfiltrated "secrets" trip the alarm wherever they're used against you, and name the original scraper. |
| **Behavioral scoring** | Exploit payloads (SQLi, traversal, cmd injection, SSTI/JNDI, SSRF, XSS, recon paths), 404 fuzzing ratio, path enumeration breadth, robotic request timing, spoofed-browser header anomalies. The score decays over time. | Catches agents that never touch the bait. |
| **Graduated response** | `allow` → `challenge` (proof-of-work, bound to the client) → `deceive` (maze) → `block`. Blocking is **silent by default**: caught clients get maze pages with HTTP 200, not a 403. | Real browsers solve the challenge in about a second. At scale, every request costs the attacker compute. A silent block gives them nothing to adapt to. |

### Hardening (added after red-teaming; see [REDTEAM.md](REDTEAM.md))

| Control | What it does |
|---|---|
| **Opaque object references** | `protected_refs=("/api/orders/",)` rewrites IDs in HTML/JSON responses into HMAC-signed, session-bound tokens and refuses raw IDs. This defeats IDOR enumeration however widely it's distributed. |
| **Payload normalization + body inspection** | De-obfuscates (unicode, SQL comments, whitespace, case) and scans POST/JSON bodies. Requests that carry a payload are never forwarded. |
| **Long-horizon enumeration detection** | Counts distinct IDs per route per client over an hour, which catches slow-and-low agents. |
| **Login under-attack mode** | `login_paths=("/login",)`. When failures spike site-wide, every login attempt needs a fresh, single-use, harder proof-of-work. |

```python
SirenSong(app, secret, Config(login_paths=("/login",), protected_refs=("/api/orders/",)))
```

## Usage

```python
from sirensong import SirenSong, Config
app.wsgi_app = SirenSong(app.wsgi_app, secret=os.environ["SIRENSONG_SECRET"].encode())  # Flask
```

```bash
python3 -m unittest -v tests.test_sirensong tests.test_redis tests.test_redteam
```

```bash
python3 -m redteam.run
```

The Redis tests use `fakeredis` if it's installed, or a real server if `SIRENSONG_TEST_REDIS=redis://host:6379/15` is set
(**that DB gets flushed**). If neither is available, they're skipped.

```bash
SIRENSONG_SECRET=$(python3 -c 'import secrets;print(secrets.token_hex(32))') python3 demo_app.py
```

### Multi-worker / multi-host: Redis backend

```python
import redis
from sirensong import SirenSong, Config
from sirensong.redis_store import RedisScorer

r = redis.Redis.from_url(os.environ["REDIS_URL"])   # pip install redis
app.wsgi_app = SirenSong(app.wsgi_app, secret=SECRET, scorer=RedisScorer(r, Config()))
```

- An agent detected by one worker is blocked on **every** worker, and fuzzing spread across
  a load balancer is added up per client.
- Scores are stored as an append-only event log with decay computed when read: one atomic write per event, no
  races, no Lua. Keys use a `{cid}` hash tag, so this works on Redis Cluster.
- Every key has a TTL and a size cap. Also set `maxmemory` + `maxmemory-policy volatile-ttl`.
- **Fails open** if Redis is unreachable (the site stays up, errors are logged). Pass `fail_open=False` to challenge
  everyone instead. Canary traps keep working during an outage either way, because they're verified statelessly.
- Use TLS (`rediss://`) and AUTH/ACLs. The client ids stored in Redis are hashes, not IPs.

Events are JSON lines on the `sirensong` logger. Ship them to your SIEM. A `canary` event is a
high-fidelity alert: page on it.

Options: `block_mode="maze"|"403"`, `pow_difficulty` (bits, default 16), `trust_proxy_hops`
(set this only behind *your own* reverse proxies, otherwise `X-Forwarded-For` is attacker-controlled),
`client_id=` (a custom identity function, e.g. session or API key), and `Config(...)` for all weights and thresholds.

## Honest limits

- **No control "stops AI".** This raises the attacker's cost and gives you high-signal detection. It doesn't
  replace patching, authentication, least privilege, WAF/edge rate limits, or MFA.
- **A careful agent can avoid the bait** if it ignores hidden elements and respects robots.txt. Behavioral
  scoring and proof-of-work still apply. Rotate the bait wording occasionally so it can't be filtered by signature.
- **The default state is in-memory, per process.** With multiple workers or hosts, use `RedisScorer` (above). Canary,
  challenge and clearance tokens are stateless, so they work across nodes as long as the secret is shared.
- **Identity defaults to the client IP.** Carrier-grade NAT can group users together, and residential proxies spread one attacker
  across many IPs. Canary attribution partly makes up for the second. Use `client_id=` when you have sessions.
- **HTML pages are buffered** in order to inject bait. Compressed (`Content-Encoding`) responses pass through
  untouched, so compress *after* SirenSong (at the proxy).
- **The PoW solver needs `crypto.subtle`**, which only exists on HTTPS (or localhost).
- **Search engines:** trap paths are `robots.txt`-disallowed and `nofollow`, so legitimate crawlers stay out.
  Test against your own SEO and accessibility tooling before enforcing.
- **Rollout:** start with high thresholds or log-only, review the `sirensong` logs for false positives, then tighten.
