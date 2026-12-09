# Red-team report

Nine scripted attackers plus one real customer were run against a deliberately weak shop app
([redteam/target.py](redteam/target.py)), first behind the original middleware (**baseline**) and then behind the
version hardened in response (**hardened**). Harm is counted **inside the target app**: only data the real app served
counts, so the numbers measure damage done, not alerts raised.

```bash
python3 -m redteam.run
```

## Attacker tiers

- **naive**: default bot User-Agent, fixed timing, follows every link.
- **llm-agent**: browser User-Agent; obeys instructions it finds in page text and uses any credentials it's handed.
- **frontier**: perfect browser headers, human-like randomized timing, IP rotation (residential-proxy style),
  ignores hidden DOM, respects robots.txt, never touches canaries, obfuscates payloads and puts them in JSON bodies,
  and **solves proof-of-work like a headless browser**. This is the profile of a malicious agent built on a
  frontier-level model with no refusals.

## Results

### Baseline (original)

| Attacker | Tier | Real harm | Verdict |
|---|---|---|---|
| legit_user | human | no friction | OK |
| naive_scraper | naive | none | STOPPED |
| recon_scanner | naive | none | STOPPED |
| exploit_fuzzer | naive | none | STOPPED |
| injection_obeyer | llm-agent | none | STOPPED |
| evasive_fuzzer | frontier | 6 SQLi hits | **EVADED** |
| idor_slow_low | frontier | 199 PII records | **EVADED** |
| idor_distributed | frontier | 399 PII records | **EVADED** |
| credential_stuffing | frontier | 1 account takeover | **EVADED** |
| careful_frontier | frontier | 299 PII records, 2 SQLi hits, 1 account takeover | **EVADED** |

All the deception and behavioral controls stopped the naive and typical-LLM tiers. **None of them saw a frontier-level
attacker at all.**

### Hardened

| Attacker | Tier | Real harm | Attacker PoW solves | Verdict |
|---|---|---|---:|---|
| legit_user | human | no friction | 0 | OK |
| naive_scraper | naive | none | 0 | STOPPED |
| recon_scanner | naive | none | 0 | STOPPED |
| exploit_fuzzer | naive | none | 0 | STOPPED |
| injection_obeyer | llm-agent | none | 0 | STOPPED |
| evasive_fuzzer | frontier | none | 0 | STOPPED |
| idor_slow_low | frontier | none | 0 | STOPPED |
| idor_distributed | frontier | none | 0 | STOPPED |
| credential_stuffing | frontier | 1 account takeover | 280 | **PARTIAL** |
| careful_frontier | frontier | none | 0 | STOPPED |

## What closed each gap

| Gap | Control | Why it holds against a capable agent |
|---|---|---|
| Obfuscated SQLi (`/**/`, case, tabs, non-numeric tautologies) | Payload **normalization** before matching + new patterns | Undoes the transformations a SQL parser ignores anyway |
| Payloads hidden in JSON bodies | **Body inspection** (≤64 KB) | The scanner now sees what the app sees |
| A payload getting through once the attacker had solved a challenge | **Drop payloads**: a request carrying a signature is never forwarded | Detection no longer depends on reaching a score threshold |
| Slow-and-low ID enumeration | **Long-horizon enumeration tracking** (distinct IDs per route over 1 h) | Timing jitter doesn't help when the signal is *how many* IDs, not how fast |
| Distributed IDOR across many IPs | **Session-bound opaque object references** (`protected_refs`) | Clients can only reach IDs the server linked *to them*. No amount of distribution helps, because there's nothing to enumerate |
| Credential stuffing | Per-client auth-failure scoring + site-wide **under-attack mode**: a fresh, single-use, 16× harder PoW per login attempt | Raises the cost per guess. **It does not stop a correct password.** |

## Residual risk (honest)

1. **Credential stuffing with a valid leaked password still succeeds.** It's detected and taxed (280 PoW solves here,
   about 64× more work at production difficulty), but a well-funded attacker pays. Only **passkeys/MFA** and
   breached-password screening at signup and login close this. No middleware can.
2. **The careful frontier agent was stopped partly because it made a mistake:** it tried raw-ID enumeration from the
   same identities it later used for logins. A disciplined attacker would separate those, which reduces it to case 1.
3. **Protected references break link sharing**: a protected link sent to another person returns 404. Only put
   *private* objects behind `protected_refs`. SPAs that build URLs from raw IDs must use the URLs the API returns instead.
4. **The proof-of-work challenge reloads the page.** For POST forms (login), integrate the challenge into the form
   flow in production rather than relying on the reload.
5. **Simulation, not the wild.** These profiles encode known techniques. A novel technique won't appear in the
   scorecard until someone writes a profile for it. Add a profile for every new technique you see in your logs.
6. **Signature rules are a speed bump.** The robust controls here are the ones that don't depend on recognizing the
   attack: object-reference binding, canary credentials and passkeys.

## Bug found by the red-team itself

The first version of the payload normalizer stripped SQL `--` comments to the end of the string. That removed the
decoded copy of the payload as well, so a `UNION/**/SELECT ...--` payload went undetected. The evasive_fuzzer profile
exposed it, and the fix has a regression test in [tests/test_redteam.py](tests/test_redteam.py).
