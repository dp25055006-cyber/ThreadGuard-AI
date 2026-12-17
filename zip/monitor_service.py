"""
ThreadGuard AI - Threads Monitoring Service
"""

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