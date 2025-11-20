import sys
import tempfile
import time
import unittest
from pathlib import Path

APP_DIR = Path(__file__).resolve().parents[1]
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

import registry_utils


class RegistryCacheTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        registry_utils._CACHE_PATH = Path(self.tmp_dir.name) / "registry_cache.json"
        registry_utils._CACHE_TTL = 60
        registry_utils._CACHE.clear()
        registry_utils._CACHE_INITIALIZED = True
        registry_utils._RATE_LIMIT_UNTIL = 0.0

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    def test_cache_set_and_get(self) -> None:
        image_ref = "nginx:latest"
        digest = "sha256:1234"
        registry_utils._cache_set(image_ref, digest)

        cached = registry_utils._cache_get(image_ref)
        self.assertEqual(digest, cached)
        self.assertTrue(registry_utils._CACHE_PATH.exists())

    def test_cache_get_expires_entries(self) -> None:
        image_ref = "redis:latest"
        registry_utils._CACHE[image_ref] = {
            "digest": "sha256:abcd",
            "timestamp": time.time() - 120,
        }

        cached = registry_utils._cache_get(image_ref)
        self.assertEqual("", cached)

    def test_rate_limit_backoff(self) -> None:
        registry_utils._schedule_rate_limit_backoff()
        self.assertTrue(registry_utils._RATE_LIMIT_UNTIL > time.time())
        self.assertTrue(registry_utils._rate_limited())


if __name__ == "__main__":
    unittest.main()
