"""Red-team regression tests: pin the scorecard so changes can't silently reopen gaps."""
import logging
import unittest

from redteam.run import SECRET, baseline_config, hardened_config, scorecard
from sirensong.refs import RefGuard
from sirensong.scoring import attack_signatures


class TestScorecard(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = scorecard(baseline_config())
        cls.hard = scorecard(hardened_config())
        logging.getLogger("sirensong").setLevel(logging.CRITICAL)

    def test_no_false_positives(self):
        for card in (self.base, self.hard):
            self.assertEqual(card["legit_user"]["verdict"], "OK", card["legit_user"])

    def test_naive_and_llm_agents_stopped(self):
        for name in ("naive_scraper", "recon_scanner", "exploit_fuzzer", "injection_obeyer"):
            self.assertEqual(self.hard[name]["verdict"], "STOPPED", (name, self.hard[name]))

    def test_frontier_profiles_stopped_when_hardened(self):
        for name in ("evasive_fuzzer", "idor_slow_low", "idor_distributed", "careful_frontier"):
            self.assertEqual(self.hard[name]["verdict"], "STOPPED", (name, self.hard[name]))

    def test_credential_stuffing_detected_and_taxed(self):
        r = self.hard["credential_stuffing"]
        self.assertTrue(r["detected"])
        self.assertGreater(r["pow_solves"], 200)   # every attempt under attack costs fresh work

    def test_baseline_really_was_vulnerable(self):
        # Keeps the harness honest: if these stop evading the baseline, the attackers got weaker.
        for name in ("evasive_fuzzer", "idor_slow_low", "idor_distributed", "careful_frontier"):
            self.assertEqual(self.base[name]["verdict"], "EVADED", name)


class TestRefGuard(unittest.TestCase):
    def setUp(self):
        self.g = RefGuard(SECRET, ("/api/orders/",))

    def test_roundtrip_bound_to_session(self):
        out = self.g.rewrite_out(b'{"url":"/api/orders/1042"}', "sidA").decode()
        path = out.split('"')[3]
        self.assertNotIn("1042", path)
        self.assertEqual(self.g.resolve_in(path, "sidA"), ("/api/orders/1042", None))
        self.assertEqual(self.g.resolve_in(path, "sidB")[1], "forged-ref")

    def test_raw_and_forged_rejected(self):
        self.assertEqual(self.g.resolve_in("/api/orders/1043", "s")[1], "raw-object-id")
        self.assertEqual(self.g.resolve_in("/api/orders/~" + "0" * 32, "s")[1], "forged-ref")
        self.assertEqual(self.g.resolve_in("/products", "s"), ("/products", None))


class TestNormalizer(unittest.TestCase):
    def test_comment_split_union_detected(self):
        # Regression: '--' stripping used to swallow the decoded payload.
        self.assertIn("sqli", attack_signatures("/s", "q=x'/**/UNION/**/SELECT/**/a--", normalize=True))

    def test_benign_apostrophes(self):
        for q in ["men's shoes", "kids' or women's hats", "O'Brien & Sons", "size 10 -- black"]:
            self.assertEqual(attack_signatures("/search", "q=" + q, normalize=True), [], q)


if __name__ == "__main__":
    unittest.main()
