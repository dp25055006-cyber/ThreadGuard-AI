"""
ThreadGuard AI - Threads API Models
"""

from dataclasses import dataclass


@dataclass
class ThreadsPost:
    """
    Normalized Threads post representation.
    """

    id: str
    text: str
    username: str | None = None
    permalink: str | None = None
    timestamp: str | None = None
    media_type: str | None = None
    media_product_type: str | None = None


def normalize_threads_post(
    data: dict
) -> ThreadsPost:
    """
    Convert a Threads API response object
    into a normalized ThreadsPost.
    """

    if not isinstance(data, dict):
        raise TypeError(
            "Threads post data must be a dictionary."
        )

    post_id = data.get(
        "id"
    )

    if post_id is None:
        raise ValueError(
            "Threads post is missing an id."
        )

    return ThreadsPost(
        id=str(post_id),

        text=data.get(
            "text",
            ""
        ) or "",

        username=data.get(
            "username"
        ),

        permalink=data.get(
            "permalink"
        ),

        timestamp=data.get(
            "timestamp"
        ),

        media_type=data.get(
            "media_type"
        ),

        media_product_type=data.get(
            "media_product_type"
        ),
    )