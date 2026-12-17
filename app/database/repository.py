"""
ThreadGuard AI - Analysis Repository

Handles saving and retrieving ThreadGuard analysis results
and monitoring history.
"""


import json
from datetime import datetime, timezone

from app.database.database import (
    get_connection,
    initialize_database,
)


# ---------------------------------------------------------
# Analysis repository
# ---------------------------------------------------------

def save_analysis(result: dict) -> int:
    """
    Save a ThreadGuard analysis result.

    Returns:
        The database ID of the saved analysis.
    """

    initialize_database()

    ml_result = result.get(
        "ml_analysis",
        {}
    )

    threat_intelligence = result.get(
        "threat_intelligence",
        {}
    )

    risk_reasons = result.get(
        "risk_reasons",
        []
    )

    created_at = datetime.now(
        timezone.utc
    ).isoformat()

    connection = get_connection()

    cursor = connection.cursor()

    cursor.execute(
        """
        INSERT INTO analyses (
            post_text,
            risk_score,
            risk_level,
            ml_prediction,
            ml_confidence,
            ti_score,
            recommendation,
            risk_reasons,
            created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            result.get(
                "post",
                ""
            ),

            result.get(
                "risk_score",
                0
            ),

            result.get(
                "risk_level",
                "LOW"
            ),

            ml_result.get(
                "prediction"
            ),

            ml_result.get(
                "confidence"
            ),

            threat_intelligence.get(
                "risk_score",
                0
            ),

            result.get(
                "recommendation",
                ""
            ),

            json.dumps(
                risk_reasons
            ),

            created_at,
        ),
    )

    analysis_id = cursor.lastrowid

    connection.commit()

    connection.close()

    return analysis_id


def get_analysis(
    analysis_id: int
) -> dict | None:
    """
    Retrieve one analysis by database ID,
    including associated Threads account metadata.
    """

    initialize_database()

    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute(
            """
            SELECT
                a.*,
                tm.threads_post_id,
                tm.username,
                tm.permalink,
                tm.timestamp AS threads_timestamp,
                tm.media_type,
                tm.media_product_type
            FROM analyses AS a
            LEFT JOIN thread_metadata AS tm
                ON tm.analysis_id = a.id
            WHERE a.id = ?
            """,
            (analysis_id,),
        )

        row = cursor.fetchone()

        if row is None:
            return None

        return _row_to_dict(row)

    finally:
        connection.close()

def get_analysis_history(
    limit: int = 50
) -> list:
    """
    Retrieve recent analysis history,
    including associated Threads account metadata.
    """

    initialize_database()

    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute(
            """
            SELECT
                a.*,
                tm.threads_post_id,
                tm.username,
                tm.permalink,
                tm.timestamp AS threads_timestamp,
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

        return [
            _row_to_dict(row)
            for row in rows
        ]

    finally:
        connection.close()
        
def get_analysis_statistics() -> dict:
    """
    Return basic analysis statistics.
    """

    initialize_database()

    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute(
            """
            SELECT
                COUNT(*) AS total,
                COALESCE(
                    SUM(
                        CASE
                            WHEN risk_level = 'HIGH'
                            THEN 1
                            ELSE 0
                        END
                    ),
                    0
                ) AS high,
                COALESCE(
                    SUM(
                        CASE
                            WHEN risk_level = 'MEDIUM'
                            THEN 1
                            ELSE 0
                        END
                    ),
                    0
                ) AS medium,
                COALESCE(
                    SUM(
                        CASE
                            WHEN risk_level = 'LOW'
                            THEN 1
                            ELSE 0
                        END
                    ),
                    0
                ) AS low
            FROM analyses
            """
        )

        row = cursor.fetchone()

        return {
            "total": row["total"],
            "high": row["high"],
            "medium": row["medium"],
            "low": row["low"],
        }

    finally:
        connection.close()

# ---------------------------------------------------------
# Threads processed-post repository
# ---------------------------------------------------------

def is_thread_post_processed(
    threads_post_id: str
) -> bool:
    """
    Check whether a Threads post has already
    been processed by ThreadGuard.
    """

    if not isinstance(
        threads_post_id,
        str
    ):
        raise TypeError(
            "Threads post ID must be a string."
        )

    threads_post_id = (
        threads_post_id.strip()
    )

    if not threads_post_id:
        raise ValueError(
            "Threads post ID cannot be empty."
        )

    initialize_database()

    connection = get_connection()

    cursor = connection.cursor()

    cursor.execute(
        """
        SELECT 1
        FROM processed_threads_posts
        WHERE threads_post_id = ?
        LIMIT 1
        """,
        (threads_post_id,),
    )

    row = cursor.fetchone()

    connection.close()

    return row is not None


def mark_thread_post_processed(
    threads_post_id: str,
    analysis_id: int | None = None,
) -> None:
    """
    Mark a Threads post as processed.
    """

    if not isinstance(
        threads_post_id,
        str
    ):
        raise TypeError(
            "Threads post ID must be a string."
        )

    threads_post_id = (
        threads_post_id.strip()
    )

    if not threads_post_id:
        raise ValueError(
            "Threads post ID cannot be empty."
        )

    processed_at = datetime.now(
        timezone.utc
    ).isoformat()

    initialize_database()

    connection = get_connection()

    cursor = connection.cursor()

    cursor.execute(
        """
        INSERT OR IGNORE INTO
        processed_threads_posts (
            threads_post_id,
            analysis_id,
            processed_at
        )
        VALUES (?, ?, ?)
        """,
        (
            threads_post_id,
            analysis_id,
            processed_at,
        ),
    )

    connection.commit()

    connection.close()


def get_processed_threads_post_count() -> int:
    """
    Return the number of Threads posts
    processed by ThreadGuard.
    """

    initialize_database()

    connection = get_connection()

    cursor = connection.cursor()

    cursor.execute(
        """
        SELECT COUNT(*)
        FROM processed_threads_posts
        """
    )

    count = cursor.fetchone()[0]

    connection.close()

    return count


# ---------------------------------------------------------
# Monitoring cycle repository
# ---------------------------------------------------------

def save_monitoring_cycle(
    keywords: list[str],
    search_type: str,
    limit_per_keyword: int,
    posts_found: int,
    posts_analyzed: int,
    posts_skipped: int,
    status: str = "COMPLETED",
    error_message: str | None = None,
    started_at: str | None = None,
    completed_at: str | None = None,
) -> int:
    """
    Save one monitoring-cycle record.

    Returns:
        The database ID of the monitoring cycle.
    """

    initialize_database()

    if started_at is None:
        started_at = datetime.now(
            timezone.utc
        ).isoformat()

    if completed_at is None:
        completed_at = datetime.now(
            timezone.utc
        ).isoformat()

    connection = get_connection()

    cursor = connection.cursor()

    cursor.execute(
        """
        INSERT INTO monitoring_cycles (
            started_at,
            completed_at,
            keywords,
            search_type,
            limit_per_keyword,
            posts_found,
            posts_analyzed,
            posts_skipped,
            status,
            error_message
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            started_at,
            completed_at,
            json.dumps(keywords),
            search_type,
            limit_per_keyword,
            posts_found,
            posts_analyzed,
            posts_skipped,
            status,
            error_message,
        ),
    )

    cycle_id = cursor.lastrowid

    connection.commit()

    connection.close()

    return cycle_id


def get_monitoring_cycle_history(
    limit: int = 50
) -> list:
    """
    Retrieve recent monitoring-cycle history.
    """

    initialize_database()

    connection = get_connection()

    cursor = connection.cursor()

    cursor.execute(
        """
        SELECT *
        FROM monitoring_cycles
        ORDER BY id DESC
        LIMIT ?
        """,
        (limit,),
    )

    rows = cursor.fetchall()

    connection.close()

    results = []

    for row in rows:

        result = dict(row)

        try:
            result["keywords"] = json.loads(
                result.get(
                    "keywords",
                    "[]"
                )
            )

        except (
            json.JSONDecodeError,
            TypeError,
        ):
            result["keywords"] = []

        results.append(result)

    return results


def get_monitoring_cycle_statistics() -> dict:
    """
    Return basic monitoring statistics.
    """

    initialize_database()

    connection = get_connection()

    cursor = connection.cursor()

    cursor.execute(
        """
        SELECT COUNT(*)
        FROM monitoring_cycles
        """
    )

    total_cycles = (
        cursor.fetchone()[0]
    )

    cursor.execute(
        """
        SELECT COUNT(*)
        FROM monitoring_cycles
        WHERE status = 'COMPLETED'
        """
    )

    completed_cycles = (
        cursor.fetchone()[0]
    )

    cursor.execute(
        """
        SELECT COUNT(*)
        FROM monitoring_cycles
        WHERE status = 'FAILED'
        """
    )

    failed_cycles = (
        cursor.fetchone()[0]
    )

    cursor.execute(
        """
        SELECT COALESCE(
            SUM(posts_found),
            0
        )
        FROM monitoring_cycles
        """
    )

    posts_found = (
        cursor.fetchone()[0]
    )

    cursor.execute(
        """
        SELECT COALESCE(
            SUM(posts_analyzed),
            0
        )
        FROM monitoring_cycles
        """
    )

    posts_analyzed = (
        cursor.fetchone()[0]
    )

    cursor.execute(
        """
        SELECT COALESCE(
            SUM(posts_skipped),
            0
        )
        FROM monitoring_cycles
        """
    )

    posts_skipped = (
        cursor.fetchone()[0]
    )

    connection.close()

    return {
        "total_cycles": total_cycles,
        "completed_cycles": completed_cycles,
        "failed_cycles": failed_cycles,
        "posts_found": posts_found,
        "posts_analyzed": posts_analyzed,
        "posts_skipped": posts_skipped,
    }


# ---------------------------------------------------------
# Row conversion
# ---------------------------------------------------------

def _row_to_dict(row) -> dict:
    """
    Convert a SQLite row into a normal Python dictionary.
    """

    result = dict(row)

    try:
        result["risk_reasons"] = json.loads(
            result.get(
                "risk_reasons",
                "[]"
            )
        )

    except (
        json.JSONDecodeError,
        TypeError,
    ):
        result["risk_reasons"] = []

    return result

def get_recent_analyses(
    limit: int = 100
) -> list:
    """
    Return recently analyzed posts from the
    existing analyses table.
    """

    if not isinstance(limit, int):
        raise TypeError(
            "limit must be an integer"
        )

    if limit < 1:
        raise ValueError(
            "limit must be at least 1"
        )

    initialize_database()

    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute(
            """
            SELECT
                id,
                post_text,
                risk_score,
                risk_level,
                ml_prediction,
                ml_confidence,
                ti_score,
                recommendation,
                risk_reasons,
                created_at
            FROM analyses
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,)
        )

        rows = cursor.fetchall()

        return [
            _row_to_dict(row)
            for row in rows
        ]

    finally:
        connection.close()


def get_campaign_analysis_posts(
    limit: int = 100
) -> list:
    """
    Return recent analyzed posts in the format
    required by the campaign detector.

    The current analyses table does not contain
    account or Threads post ID information, so
    campaign analysis currently focuses on
    content-level patterns.
    """

    analyses = get_recent_analyses(
        limit=limit
    )

    return [
        {
            "text": analysis.get(
                "post_text",
                ""
            ),
            "risk_score": analysis.get(
                "risk_score",
                0
            ),
            "risk_level": analysis.get(
                "risk_level",
                "LOW"
            ),
            "created_at": analysis.get(
                "created_at"
            ),
            "analysis_id": analysis.get(
                "id"
            ),
        }
        for analysis in analyses
    ]

# ---------------------------------------------------------
# Threads metadata repository
# ---------------------------------------------------------

def save_thread_metadata(
    post_id: str,
    username: str | None = None,
    permalink: str | None = None,
    timestamp: str | None = None,
    media_type: str | None = None,
    media_product_type: str | None = None,
    analysis_id: int | None = None,
) -> None:
    """
    Save Threads post metadata associated with an analysis.
    """

    if not isinstance(post_id, str):
        raise TypeError(
            "Threads post ID must be a string."
        )

    post_id = post_id.strip()

    if not post_id:
        raise ValueError(
            "Threads post ID cannot be empty."
        )

    initialize_database()

    created_at = datetime.now(
        timezone.utc
    ).isoformat()

    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute(
            """
            INSERT INTO thread_metadata (
                threads_post_id,
                username,
                permalink,
                timestamp,
                media_type,
                media_product_type,
                analysis_id,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(threads_post_id)
            DO UPDATE SET
                username = excluded.username,
                permalink = excluded.permalink,
                timestamp = excluded.timestamp,
                media_type = excluded.media_type,
                media_product_type = excluded.media_product_type,
                analysis_id = excluded.analysis_id
            """,
            (
                post_id,
                username,
                permalink,
                timestamp,
                media_type,
                media_product_type,
                analysis_id,
                created_at,
            ),
        )

        connection.commit()

    finally:
        connection.close()


def get_thread_metadata(
    limit: int = 100,
) -> list:
    """
    Retrieve recent Threads post metadata.
    """

    if not isinstance(limit, int):
        raise TypeError(
            "limit must be an integer."
        )

    if limit < 1:
        raise ValueError(
            "limit must be at least 1."
        )

    initialize_database()

    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute(
            """
            SELECT
                id,
                threads_post_id,
                username,
                permalink,
                timestamp,
                media_type,
                media_product_type,
                analysis_id,
                created_at
            FROM thread_metadata
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        )

        rows = cursor.fetchall()

        return [
            dict(row)
            for row in rows
        ]

    finally:
        connection.close()

# ---------------------------------------------------------
# Reporting repository
# ---------------------------------------------------------

def get_report_history() -> list:
    """
    Retrieve the complete analysis history for reporting.

    Unlike get_analysis_history(), this function intentionally
    does not apply the 100-record history limit. The Reports
    page needs the complete dataset so date/risk/search filters
    and exports are calculated from all stored analyses.
    """

    initialize_database()

    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute(
            """
            SELECT *
            FROM analyses
            ORDER BY id DESC
            """
        )

        rows = cursor.fetchall()

        return [
            _row_to_dict(row)
            for row in rows
        ]

    finally:
        connection.close()
