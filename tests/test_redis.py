"""Redis backend tests.

Runs against a real server if SIRENSONG_TEST_REDIS is set (e.g. redis://localhost:6379/15
— the DB is FLUSHED), otherwise against fakeredis if installed, otherwise skips.
The outage tests need neither.
"""
import logging
import os
import re
import unittest

from sirensong import Config, SirenSong
from sirensong.redis_store import RedisScorer
from tests import test_sirensong as base
from tests.test_sirensong import SECRET, backend, call


def make_client():
    url = os.environ.get("SIRENSONG_TEST_REDIS")
    if url:
        import redis
        r = redis.Redis.from_url(url)
        r.flushdb()
        return r
    try:
        import fakeredis
    except ImportError:
        return None
    return fakeredis.FakeRedis()


HAVE_REDIS = make_client() is not None
skip = unittest.skipUnless(HAVE_REDIS, "no redis: pip install fakeredis, or set SIRENSONG_TEST_REDIS")


class RedisMixin:
    def setUp(self):
        logging.getLogger("sirensong").setLevel(logging.CRITICAL)
        self.r = make_client()
        self.mw = SirenSong(backend, SECRET, block_mode="403", pow_difficulty=8,
                           scorer=RedisScorer(self.r))


@skip
class TestHumansRedis(RedisMixin, base.TestHumans):
    pass


@skip
class TestAgentsRedis(RedisMixin, base.TestAgents):
    pass


@skip
class TestDistributed(unittest.TestCase):
    def setUp(self):
        logging.getLogger("sirensong").setLevel(logging.CRITICAL)
        self.r = make_client()

    def worker(self):
        return SirenSong(backend, SECRET, block_mode="403", scorer=RedisScorer(self.r))

    def test_detection_on_one_worker_blocks_on_all(self):
        a, b = self.worker(), self.worker()
        _, _, page = call(a, "/", ip="20.0.0.1")
        link = re.search(r'href="(/__s/[^"]+)"', page).group(1)
        call(a, link, ip="20.0.0.1")
        self.assertEqual(call(b, "/", ip="20.0.0.1")[0], 403)

    def test_fuzzing_spread_across_workers_is_aggregated(self):
        workers = [self.worker() for _ in range(4)]
        for i in range(12):
            call(workers[i % 4], f"/probe{i}", ip="20.0.0.2")
        self.assertEqual(call(workers[0], "/", ip="20.0.0.2")[0], 429)

    def test_keys_expire_and_are_bounded(self):
        mw = self.worker()
        for i in range(500):
            call(mw, f"/p{i}", ip="20.0.0.3")
        for key in self.r.keys("sirensong:*"):
            self.assertGreater(self.r.ttl(key), 0, key)
            if self.r.type(key) == b"zset":
                self.assertLessEqual(self.r.zcard(key), 200)

    def test_score_decays(self):
        cfg = Config()
        s = RedisScorer(self.r, cfg)
        s.add_event("c1", 80.0, "test", now=1000.0)
        env = {"HTTP_USER_AGENT": "x"}
        self.assertAlmostEqual(s.assess("c1", env, 1000.0)[0], 80.0)
        self.assertAlmostEqual(s.assess("c1", env, 1000.0 + cfg.half_life)[0], 40.0)


class Broken:
    def pipeline(self, *a, **kw):
        raise ConnectionError("redis down")


class TestOutage(unittest.TestCase):
    def setUp(self):
        logging.getLogger("sirensong").setLevel(logging.CRITICAL)

    def test_fail_open_keeps_site_up(self):
        mw = SirenSong(backend, SECRET, scorer=RedisScorer(Broken()))
        self.assertEqual(call(mw, "/")[0], 200)

    def test_fail_closed_challenges(self):
        mw = SirenSong(backend, SECRET, scorer=RedisScorer(Broken(), fail_open=False))
        self.assertEqual(call(mw, "/")[0], 429)

    def test_canaries_still_work_during_outage(self):
        # Trap paths are verified statelessly, so bait-followers still get the maze.
        mw = SirenSong(backend, SECRET, scorer=RedisScorer(Broken()))
        _, _, page = call(mw, "/")
        link = re.search(r'href="(/__s/[^"]+)"', page).group(1)
        code, _, body = call(mw, link)
        self.assertEqual(code, 200)
        self.assertIn("runbook", body)


if __name__ == "__main__":
    unittest.main()
