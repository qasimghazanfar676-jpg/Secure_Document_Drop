import unittest
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

from tests import test_recipient_access as fixtures
from tests.csrf_client import csrf_client
from app import app


class TestAttack5RaceCondition(unittest.TestCase):

    def test_secure_concurrent_view_limit(self):
        workers = 10

        for trial in range(1, 6):
            with self.subTest(trial=trial):
                fixture = fixtures.TestRecipientAccess(
                    "test_atomic_concurrent_view_limit"
                )

                try:
                    fixture.setUp()
                    barrier = Barrier(workers, timeout=15)

                    def open_link(_):
                        with csrf_client(app) as client:
                            barrier.wait()
                            return client.get(
                                fixture.url
                            ).status_code

                    with ThreadPoolExecutor(
                        max_workers=workers
                    ) as pool:
                        statuses = list(
                            pool.map(open_link, range(workers))
                        )

                    count = fixture.get_view_count()

                    self.assertEqual(statuses.count(200), 1)
                    self.assertEqual(statuses.count(410), 9)
                    self.assertEqual(count, 1)

                    print(
                        f"[SECURE] Trial {trial}: "
                        f"200={statuses.count(200)}, "
                        f"410={statuses.count(410)}, "
                        f"view_count={count}"
                    )

                finally:
                    try:
                        fixture.tearDown()
                    finally:
                        fixture.doCleanups()

        print("[SECURE] All five concurrency trials passed")
        print("[SECURE] Maximum view limit preserved")




class TestAttack5TeachingFixture(unittest.TestCase):

    def test_vulnerable_concurrent_database_model(self):
        import sqlite3
        from contextlib import closing
        import tempfile
        from pathlib import Path

        workers = 10

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "race_test.db"

            with closing(sqlite3.connect(path)) as db:
                db.execute("""
                    CREATE TABLE counter (
                        id INTEGER PRIMARY KEY,
                        value INTEGER NOT NULL
                    )
                """)
                db.execute("INSERT INTO counter VALUES (1, 0)")
                db.commit()

            barrier = Barrier(workers, timeout=15)

            def worker(_):
                with closing(sqlite3.connect(path, timeout=30)) as db:
                    observed = db.execute(
                        "SELECT value FROM counter WHERE id = 1"
                    ).fetchone()[0]

                    barrier.wait()

                    db.execute(
                        "UPDATE counter SET value = value + 1 WHERE id = 1"
                    )
                    db.commit()

                    return observed

            with ThreadPoolExecutor(max_workers=workers) as pool:
                observations = list(pool.map(worker, range(workers)))

            with closing(sqlite3.connect(path)) as db:
                final_count = db.execute(
                    "SELECT value FROM counter WHERE id = 1"
                ).fetchone()[0]

            self.assertEqual(observations, [0] * workers)
            self.assertEqual(final_count, workers)

            print("[DATABASE FIXTURE] Concurrent workers: 10")
            print("[DATABASE FIXTURE] All workers observed initial count 0")
            print(f"[DATABASE FIXTURE] Actual final count: {final_count}")
            print("[DATABASE FIXTURE] Stale-state behavior reproduced")


if __name__ == "__main__":
    unittest.main()
