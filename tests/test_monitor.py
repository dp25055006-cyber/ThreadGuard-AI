"""
Tests for ThreadGuard monitoring.
"""

import os
import tempfile
import time

from app.database.database import (
    initialize_database,
)

from app.threads_api.monitor import (
    ThreadsMonitorConfig,
)

from app.threads_api.monitor_service import (
    ThreadsMonitorService,
)

from app.threads_api.models import (
    ThreadsPost,
)

from app.threads_api.scheduler import (
    ThreadsMonitorScheduler,
)


class FakeThreadsService:

    def search_posts(
        self,
        query,
        search_type,
        limit,
        since=None,
        until=None,
    ):

        return [
            ThreadsPost(
                id=f"{query}-post",
                text=(
                    f"Test post for {query}"
                ),
                username="testuser",
            )
        ]

    def analyze_post(
        self,
        post,
        save=False,
    ):

        return {
            "post": post.text,
            "risk_score": 10,
            "risk_level": "LOW",
            "risk_reasons": [],
            "recommendation": "Safe",
            "database_id": 1,
        }


def test_monitor_run_cycle():

    with tempfile.TemporaryDirectory() as temp_dir:

        original_db_path = os.getenv(
            "THREADGUARD_DB_PATH"
        )

        os.environ["THREADGUARD_DB_PATH"] = (
            os.path.join(
                temp_dir,
                "test_monitor.db",
            )
        )

        try:

            initialize_database()

            config = ThreadsMonitorConfig(
                keywords=[
                    "phishing",
                    "scam",
                ],
                search_type="RECENT",
                limit=5,
            )

            service = ThreadsMonitorService(
                threads_service=(
                    FakeThreadsService()
                ),
                config=config,
            )

            result = service.run_cycle()

            assert result["keywords"] == [
                "phishing",
                "scam",
            ]

            assert result["posts_found"] == 2

            assert result["posts_analyzed"] == 2

            assert result["posts_skipped"] == 0

            assert result["new_posts"] == 2

            assert result[
                "automatic_analysis"
            ]["enabled"] is True

            assert (
                result["status"]
                == "COMPLETED"
            )

            assert (
                result["cycle_id"]
                > 0
            )

        finally:

            if original_db_path is None:

                os.environ.pop(
                    "THREADGUARD_DB_PATH",
                    None,
                )

            else:

                os.environ[
                    "THREADGUARD_DB_PATH"
                ] = original_db_path


def test_monitor_uses_configured_search_type():

    config = ThreadsMonitorConfig(
        keywords=[
            "cybersecurity",
            "malware",
        ],
        search_type="RECENT",
        limit=10,
    )

    assert (
        config.search_type
        == "RECENT"
    )

    assert config.limit == 10


def test_monitor_scheduler_runs_and_stops():

    class FakeMonitorService:

        def __init__(self):

            self.calls = 0

        def run_cycle(self):

            self.calls += 1

            return {
                "posts_found": 0,
                "posts_analyzed": 0,
                "posts_skipped": 0,
                "results": [],
            }

    service = FakeMonitorService()

    scheduler = ThreadsMonitorScheduler(
        monitor_service=service,
        interval_seconds=1,
    )

    scheduler.start()

    time.sleep(0.2)

    assert scheduler.is_running()

    scheduler.stop()

    assert not scheduler.is_running()


def test_monitor_scheduler_rejects_invalid_interval():

    class FakeMonitorService:

        def run_cycle(self):

            return {}

    try:

        ThreadsMonitorScheduler(
            monitor_service=(
                FakeMonitorService()
            ),
            interval_seconds=0,
        )

        assert False

    except ValueError as exc:

        assert (
            str(exc)
            == "Polling interval must be at least 1 second."
        )


def test_scheduler_status_before_start():

    class FakeMonitorService:

        def run_cycle(self):

            return {}

    scheduler = ThreadsMonitorScheduler(
        monitor_service=(
            FakeMonitorService()
        ),
        interval_seconds=10,
    )

    status = scheduler.get_status()

    assert status["running"] is False

    assert (
        status["last_cycle_status"]
        == "NOT_RUN"
    )

    assert status["posts_found"] == 0

    assert status["posts_analyzed"] == 0

    assert status["posts_skipped"] == 0


def test_scheduler_status_after_cycle():

    class FakeMonitorService:

        def run_cycle(self):

            return {
                "posts_found": 5,
                "posts_analyzed": 3,
                "posts_skipped": 2,
                "cycle_id": 99,
            }

    service = FakeMonitorService()

    scheduler = ThreadsMonitorScheduler(
        monitor_service=service,
        interval_seconds=10,
    )

    scheduler.start()

    time.sleep(0.2)

    scheduler.stop()

    status = scheduler.get_status()

    assert (
        status["last_cycle_status"]
        == "COMPLETED"
    )

    assert status["posts_found"] == 5

    assert status["posts_analyzed"] == 3

    assert status["posts_skipped"] == 2

    assert status["cycle_id"] == 99

    assert (
        status["last_cycle_started_at"]
        is not None
    )

    assert (
        status["last_cycle_completed_at"]
        is not None
    )