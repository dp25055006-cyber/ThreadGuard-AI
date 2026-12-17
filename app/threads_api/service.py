"""
ThreadGuard AI - Threads API Service
"""

from app.threads_api.client import (
    ThreadsAPIClient,
)

from app.threads_api.models import (
    ThreadsPost,
    normalize_threads_post,
)

from app.analyzer.thread_analyzer import (
    analyze_thread,
)

from app.database.repository import (
    save_analysis,
    save_thread_metadata,
)


DEFAULT_USER_FIELDS = (
    "id,username,name,threads_profile_picture_url,"
    "threads_biography"
)


DEFAULT_POST_FIELDS = (
    "id,media_product_type,media_type,media_url,"
    "permalink,username,text,timestamp,shortcode,"
    "thumbnail_url,children,is_quote_post,"
    "quoted_post,reposted_post,has_replies,"
    "alt_text,link_attachment_url"
)


class ThreadsService:
    """
    High-level Threads API operations.
    """

    def __init__(
        self,
        client: ThreadsAPIClient | None = None,
    ):

        self.client = (
            client
            or ThreadsAPIClient()
        )

    def get_authenticated_user(
        self,
        fields: str = DEFAULT_USER_FIELDS,
    ) -> dict:
        """
        Retrieve the authenticated Threads user's profile.
        """

        return self.client.get(
            "/me",
            {
                "fields": fields
            }
        )
    def get_my_threads(
        self,
        since: str | int | None = None,
        until: str | int | None = None,
        limit: int = 50,
    ) -> list[dict]:
        """
        Retrieve posts created by the authenticated Threads user.

        Only retrieves posts belonging to the connected account.
        Supports optional date filtering.
        """

        params = {
            "fields": "id,username,text,timestamp,permalink",
            "limit": min(max(limit, 1), 10),
        }

        if since is not None:
            params["since"] = since

        if until is not None:
            params["until"] = until

        response = self.client.get(
            "/me/threads",
            params,
        )

        return response.get("data", [])
        
    def search_posts(
        self,
        query: str,
        search_type: str = "RECENT",
        limit: int = 25,
        fields: str = DEFAULT_POST_FIELDS,
        since: str | int | None = None,
        until: str | int | None = None,
    ) -> list[ThreadsPost]:
        """
        Search public Threads posts using keyword search.

        since:
            Optional start time for the search window.

        until:
            Optional end time for the search window.
        """

        if not isinstance(query, str):
            raise TypeError(
                "Search query must be a string."
            )

        if not query.strip():
            raise ValueError(
                "Search query cannot be empty."
            )

        search_type = search_type.upper()

        if search_type not in {
            "TOP",
            "RECENT",
        }:
            raise ValueError(
                "search_type must be TOP or RECENT."
            )

        if not isinstance(limit, int):
            raise TypeError(
                "limit must be an integer."
            )

        if limit < 1 or limit > 100:
            raise ValueError(
                "limit must be between 1 and 100."
            )

        request_params = {
            "q": query.strip(),
            "search_type": search_type,
            "limit": limit,
            "fields": (
                "id,text,username,"
                "permalink,timestamp,"
                "media_type,media_product_type"
            ),
        }

        # -------------------------------------------------
        # Optional time-window filtering
        # -------------------------------------------------

        if since is not None:
            request_params["since"] = since

        if until is not None:
            request_params["until"] = until

        response = self.client.get(
            "/keyword_search",
            request_params,
        )

        posts = response.get(
            "data",
            []
        )

        if not isinstance(posts, list):
            raise ValueError(
                "Threads API returned invalid post data."
            )

        return [
            normalize_threads_post(
                post
            )
            for post in posts
        ]

    def analyze_post(
        self,
        post: ThreadsPost,
        save: bool = False,
    ) -> dict:
        """
        Analyze a normalized Threads post
        using ThreadGuard AI.

        If save=True, store both the analysis
        and Threads metadata in the local database.
        """

        result = analyze_thread(
            post.text
        )

        result["threads_metadata"] = {
            "id": post.id,
            "username": post.username,
            "permalink": post.permalink,
            "timestamp": post.timestamp,
            "media_type": post.media_type,
            "media_product_type": (
                post.media_product_type
            ),
        }

        if save:

            analysis_id = save_analysis(
                result
            )

            save_thread_metadata(
                post_id=post.id,
                username=post.username,
                permalink=post.permalink,
                timestamp=post.timestamp,
                media_type=post.media_type,
                media_product_type=(
                    post.media_product_type
                ),
                analysis_id=analysis_id,
            )

            result[
                "database_id"
            ] = analysis_id

        return result

    def search_and_analyze(
        self,
        query: str,
        search_type: str = "RECENT",
        limit: int = 25,
        save: bool = False,
        since: str | int | None = None,
        until: str | int | None = None,
    ) -> list[dict]:
        """
        Search Threads posts and analyze each result.
        """

        posts = self.search_posts(
            query=query,
            search_type=search_type,
            limit=limit,
            since=since,
            until=until,
        )

        results = []

        for post in posts:

            result = self.analyze_post(
                post,
                save=save,
            )

            results.append(
                result
            )

        return results