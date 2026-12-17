"""
ThreadGuard AI - Threads Monitoring Service
"""
import time
from datetime import datetime, timezone

from app.threads_api.models import ThreadsPost
from app.threads_api.service import ThreadsService
from app.threads_api.monitor import ThreadsMonitorConfig

from app.database.repository import (
    is_thread_post_processed,
    mark_thread_post_processed,
    save_monitoring_cycle,
)


class ThreadsMonitorService:
    """
    Executes monitoring cycles against the Threads API.

    The monitoring service keeps a checkpoint representing
    when this monitor instance started.

    Only posts newer than that checkpoint are requested
    from the Threads API.
    """

    def __init__(
        self,
        threads_service: ThreadsService | None = None,
        config: ThreadsMonitorConfig | None = None,
    ):
        self.threads_service = (
            threads_service
            or ThreadsService()
        )

        self.config = (
            config
            or ThreadsMonitorConfig()
        )

        # -------------------------------------------------
        # Monitor start checkpoint
        # -------------------------------------------------

        self.monitor_started_at = datetime.now(
            timezone.utc
        )

    def monitor_my_threads_once(
        self,
        duration_seconds: int = 180,
        poll_interval_seconds: int = 10,
    ) -> dict:
        """
        Monitor the authenticated user's Threads posts
        for a fixed duration.

        Only posts created after monitoring starts
        are analyzed and saved.
        """

        if duration_seconds < 1:
            raise ValueError(
                "duration_seconds must be at least 1."
            )

        if poll_interval_seconds < 1:
            raise ValueError(
                "poll_interval_seconds must be at least 1."
            )

        monitor_started_at = datetime.now(
            timezone.utc
        )

        start_timestamp = int(
            monitor_started_at.timestamp()
        )
        # Meta's API clock may lag behind the local system.
        # Request a slightly earlier range to avoid HTTP 500
        # caused by a future "since" timestamp.
        api_since_timestamp = max(
            0,
            start_timestamp - 300,
        )

        end_time = time.monotonic() + duration_seconds

        seen_post_ids = set()
        analyzed_results = []
        skipped_post_ids = []
        detected_posts = []

        while time.monotonic() < end_time:

            posts = self.threads_service.get_my_threads(
                since=api_since_timestamp,
                limit=100,
            )

            for post in posts:

                if not isinstance(post, ThreadsPost):
                    if not isinstance(post, dict):
                        continue
                    try:
                        if hasattr(ThreadsPost, "model_validate"):
                            post = ThreadsPost.model_validate(post)
                        else:
                            post = ThreadsPost(**post)
                    except (TypeError, ValueError):
                        continue

                if not post.id or not post.timestamp:
                    continue

                # Parse the post's published timestamp.
                try:
                    post_time = datetime.fromisoformat(
                        post.timestamp.replace(
                            "Z",
                            "+00:00",
                        )
                    )
                except (ValueError, TypeError):
                    continue

                # Treat timezone-naive timestamps as UTC.
                if post_time.tzinfo is None:
                    post_time = post_time.replace(tzinfo=timezone.utc)
                else:
                    post_time = post_time.astimezone(timezone.utc)

                # Ignore posts published before monitoring began.
                if post_time <= monitor_started_at:
                    continue

                # Avoid duplicate processing during this run.
                if post.id in seen_post_ids:
                    continue

                seen_post_ids.add(post.id)

                # Avoid analyzing posts already processed before.
                if is_thread_post_processed(post.id):
                    skipped_post_ids.append(post.id)
                    continue

                # Analyze and save using the existing pipeline.
                analysis = self.threads_service.analyze_post(
                    post,
                    save=True,
                )

                mark_thread_post_processed(
                    post.id,
                    analysis_id=analysis.get("database_id"),
                )

                analyzed_results.append(analysis)

                detected_posts.append({
                    "username": getattr(post, "username", None),
                    "text": getattr(post, "text", None),
                })

            remaining = end_time - time.monotonic()

            if remaining > 0:
                time.sleep(
                    min(poll_interval_seconds, remaining)
                )

        return {
            "status": "COMPLETED",
            "monitor_started_at": (
                monitor_started_at.isoformat()
            ),
            "duration_seconds": duration_seconds,
            "posts_analyzed": len(analyzed_results),
            "posts_skipped": len(skipped_post_ids),
            "results": analyzed_results,
            "detected_posts": detected_posts,
        }

    def run_cycle(self) -> dict:
        """
        Execute one monitoring cycle.

        Only posts newer than the monitor start checkpoint
        are requested.

        New Threads posts are automatically analyzed,
        saved, and marked as processed.

        Previously processed posts are skipped.

        The completed monitoring cycle is also
        stored in the database.
        """

        started_at = datetime.now(
            timezone.utc
        ).isoformat()

        all_posts = []

        analyzed_results = []

        skipped_post_ids = []

        keyword_results = {}

        seen_post_ids = set()

        # -------------------------------------------------
        # Current upper time boundary
        # -------------------------------------------------

        current_time = datetime.now(
            timezone.utc
        )

        since_timestamp = int(
            self.monitor_started_at.timestamp()
        )

        until_timestamp = int(
            current_time.timestamp()
        )

        try:

            for keyword in self.config.keywords:

                posts = (
                    self.threads_service.search_posts(
                        query=keyword,
                        search_type=(
                            self.config.search_type
                        ),
                        limit=self.config.limit,
                        since=since_timestamp,
                        until=until_timestamp,
                    )
                )

                keyword_results[keyword] = len(
                    posts
                )

                for post in posts:

                    all_posts.append(post)

                    if not isinstance(
                        post,
                        ThreadsPost
                    ):
                        raise TypeError(
                            "Threads monitoring returned "
                            "an invalid post object."
                        )

                    post_id = post.id

                    # -------------------------------------------------
                    # Prevent duplicate processing within one cycle.
                    # -------------------------------------------------

                    if post_id in seen_post_ids:

                        skipped_post_ids.append(
                            post_id
                        )

                        continue

                    seen_post_ids.add(
                        post_id
                    )

                    # -------------------------------------------------
                    # Check persistent database history.
                    # -------------------------------------------------

                    if is_thread_post_processed(
                        post_id
                    ):

                        skipped_post_ids.append(
                            post_id
                        )

                        continue

                    # -------------------------------------------------
                    # Automatically analyze new post.
                    # -------------------------------------------------

                    analysis = (
                        self.threads_service.analyze_post(
                            post,
                            save=True,
                        )
                    )

                    analysis_id = (
                        analysis.get(
                            "database_id"
                        )
                    )

                    # -------------------------------------------------
                    # Mark successfully analyzed post.
                    # -------------------------------------------------

                    mark_thread_post_processed(
                        post_id,
                        analysis_id=analysis_id,
                    )

                    analyzed_results.append(
                        analysis
                    )

            posts_found = len(
                all_posts
            )

            posts_analyzed = len(
                analyzed_results
            )

            posts_skipped = len(
                skipped_post_ids
            )

            completed_at = datetime.now(
                timezone.utc
            ).isoformat()

            cycle_id = save_monitoring_cycle(
                keywords=self.config.keywords,
                search_type=self.config.search_type,
                limit_per_keyword=self.config.limit,
                posts_found=posts_found,
                posts_analyzed=posts_analyzed,
                posts_skipped=posts_skipped,
                status="COMPLETED",
                started_at=started_at,
                completed_at=completed_at,
            )

            return {
                "cycle_id": cycle_id,

                "keywords": (
                    self.config.keywords.copy()
                ),

                "search_type": (
                    self.config.search_type
                ),

                "limit": self.config.limit,

                "monitor_started_at": (
                    self.monitor_started_at.isoformat()
                ),

                "search_since": (
                    self.monitor_started_at.isoformat()
                ),

                "search_until": (
                    current_time.isoformat()
                ),

                "keyword_results": (
                    keyword_results
                ),

                "posts_found": (
                    posts_found
                ),

                "posts_analyzed": (
                    posts_analyzed
                ),

                "posts_skipped": (
                    posts_skipped
                ),

                "new_posts": (
                    posts_analyzed
                ),

                "automatic_analysis": {
                    "enabled": True,
                    "posts_analyzed": posts_analyzed,
                    "posts_skipped": posts_skipped,
                },

                "skipped_post_ids": (
                    skipped_post_ids
                ),

                "status": "COMPLETED",

                "results": (
                    analyzed_results
                ),
            }

        except Exception as exc:

            completed_at = datetime.now(
                timezone.utc
            ).isoformat()

            save_monitoring_cycle(
                keywords=self.config.keywords,
                search_type=self.config.search_type,
                limit_per_keyword=self.config.limit,
                posts_found=len(all_posts),
                posts_analyzed=len(
                    analyzed_results
                ),
                posts_skipped=len(
                    skipped_post_ids
                ),
                status="FAILED",
                error_message=str(exc),
                started_at=started_at,
                completed_at=completed_at,
            )

            raise