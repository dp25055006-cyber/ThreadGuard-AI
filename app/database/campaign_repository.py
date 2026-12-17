"""
ThreadGuard AI - Campaign Repository

Provides database queries specifically for
campaign-level and account-level detection.
"""

from app.database.database import (
    get_connection,
    initialize_database,
)


def get_campaign_posts(
    limit: int = 100,
) -> list:
    """
    Return recent analyzed Threads posts together
    with their Threads account metadata.
    """

    if not isinstance(limit, int):
        raise TypeError("limit must be an integer")

    if limit < 1:
        raise ValueError("limit must be at least 1")

    initialize_database()

    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute(
            """
            SELECT
                a.id AS analysis_id,
                a.post_text,
                a.risk_score,
                a.risk_level,
                a.ml_prediction,
                a.ml_confidence,
                a.ti_score,
                a.recommendation,
                a.risk_reasons,
                a.created_at,

                tm.threads_post_id,
                tm.username,
                tm.permalink,
                tm.timestamp,
                tm.media_type,
                tm.media_product_type

            FROM analyses AS a

            LEFT JOIN thread_metadata AS tm
                ON tm.analysis_id = a.id

            ORDER BY a.id DESC

            LIMIT ?
            """,
            (limit,),
        )

        rows = cursor.fetchall()

        posts = []

        for row in rows:
            posts.append(
                {
                    "analysis_id": row["analysis_id"],
                    "text": row["post_text"] or "",
                    "risk_score": row["risk_score"] or 0,
                    "risk_level": row["risk_level"] or "LOW",
                    "ml_prediction": row["ml_prediction"],
                    "ml_confidence": row["ml_confidence"],
                    "ti_score": row["ti_score"],
                    "recommendation": row["recommendation"],
                    "risk_reasons": row["risk_reasons"],
                    "created_at": row["created_at"],
                    "threads_post_id": row["threads_post_id"],
                    "username": row["username"],
                    "permalink": row["permalink"],
                    "timestamp": row["timestamp"],
                    "media_type": row["media_type"],
                    "media_product_type": row["media_product_type"],
                }
            )

        return posts

    finally:
        connection.close()


def get_account_activity(
    limit: int = 500,
) -> list:
    """
    Return account-level activity summary.

    Each account contains:
    - number of analyzed posts
    - average risk score
    - maximum risk score
    - high-risk count
    - medium-risk count
    - low-risk count
    """

    posts = get_campaign_posts(limit=limit)

    accounts = {}

    for post in posts:
        username = post.get("username")

        if not username:
            continue

        username = username.strip()

        if not username:
            continue

        if username not in accounts:
            accounts[username] = {
                "username": username,
                "post_count": 0,
                "risk_scores": [],
                "high_risk_posts": 0,
                "medium_risk_posts": 0,
                "low_risk_posts": 0,
                "post_ids": [],
            }

        account = accounts[username]

        account["post_count"] += 1

        score = post.get("risk_score", 0)

        try:
            score = int(score)
        except (TypeError, ValueError):
            score = 0

        account["risk_scores"].append(score)

        risk_level = str(
            post.get("risk_level", "LOW")
        ).upper()

        if risk_level == "HIGH":
            account["high_risk_posts"] += 1

        elif risk_level == "MEDIUM":
            account["medium_risk_posts"] += 1

        else:
            account["low_risk_posts"] += 1

        post_id = post.get("threads_post_id")

        if post_id:
            account["post_ids"].append(post_id)

    results = []

    for username, account in accounts.items():

        scores = account["risk_scores"]

        average_score = (
            sum(scores) / len(scores)
            if scores
            else 0
        )

        maximum_score = (
            max(scores)
            if scores
            else 0
        )

        results.append(
            {
                "username": username,
                "post_count": account["post_count"],
                "average_risk_score": round(
                    average_score,
                    2,
                ),
                "maximum_risk_score": maximum_score,
                "high_risk_posts": account[
                    "high_risk_posts"
                ],
                "medium_risk_posts": account[
                    "medium_risk_posts"
                ],
                "low_risk_posts": account[
                    "low_risk_posts"
                ],
                "post_ids": account["post_ids"],
            }
        )

    results.sort(
        key=lambda item: (
            item["maximum_risk_score"],
            item["post_count"],
        ),
        reverse=True,
    )

    return results