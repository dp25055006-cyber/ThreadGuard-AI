import sqlite3

from app.database.database import (
    get_connection,
    initialize_database,
)

from app.database.repository import (
    save_analysis,
    get_analysis,
    get_analysis_history,
    get_analysis_statistics,
)
from app.database.repository import (
    get_monitoring_cycle_history,
    get_monitoring_cycle_statistics,
    save_monitoring_cycle,
)

def setup_function():
    """
    Create the database before each test.
    """

    initialize_database()


def test_database_connection():

    connection = get_connection()

    assert isinstance(
        connection,
        sqlite3.Connection
    )

    connection.close()


def test_database_table_exists():

    connection = get_connection()

    cursor = connection.cursor()

    cursor.execute(
        """
        SELECT name
        FROM sqlite_master
        WHERE type = 'table'
        AND name = 'analyses'
        """
    )

    result = cursor.fetchone()

    connection.close()

    assert result is not None


def test_save_analysis():

    result = {
        "post": "Test security post",
        "risk_score": 50,
        "risk_level": "MEDIUM",

        "ml_analysis": {
            "prediction": "PHISHING",
            "confidence": 0.80,
        },

        "threat_intelligence": {
            "risk_score": 40,
        },

        "risk_reasons": [
            "Test security reason"
        ],

        "recommendation": (
            "Exercise caution."
        ),
    }

    analysis_id = save_analysis(
        result
    )

    assert analysis_id is not None
    assert analysis_id > 0


def test_get_analysis():

    result = {
        "post": "Retrieve test post",
        "risk_score": 70,
        "risk_level": "HIGH",

        "ml_analysis": {
            "prediction": "SCAM",
            "confidence": 0.75,
        },

        "threat_intelligence": {
            "risk_score": 80,
        },

        "risk_reasons": [
            "Test reason"
        ],

        "recommendation": (
            "Do not interact with this post."
        ),
    }

    analysis_id = save_analysis(
        result
    )

    saved = get_analysis(
        analysis_id
    )

    assert saved is not None
    assert saved["id"] == analysis_id
    assert saved["post_text"] == (
        "Retrieve test post"
    )
    assert saved["risk_score"] == 70
    assert saved["risk_level"] == "HIGH"


def test_get_analysis_not_found():

    result = get_analysis(
        999999999
    )

    assert result is None


def test_analysis_history():

    result = {
        "post": "History test",
        "risk_score": 20,
        "risk_level": "LOW",

        "ml_analysis": {
            "prediction": "SAFE",
            "confidence": 0.90,
        },

        "threat_intelligence": {
            "risk_score": 0,
        },

        "risk_reasons": [],

        "recommendation": (
            "Continue normal security precautions."
        ),
    }

    save_analysis(
        result
    )

    history = get_analysis_history(
        limit=10
    )

    assert isinstance(
        history,
        list
    )

    assert len(history) >= 1


def test_analysis_statistics():

    result = {
        "post": "Statistics test",
        "risk_score": 90,
        "risk_level": "HIGH",

        "ml_analysis": {
            "prediction": "PHISHING",
            "confidence": 0.90,
        },

        "threat_intelligence": {
            "risk_score": 100,
        },

        "risk_reasons": [
            "Malicious indicator"
        ],

        "recommendation": (
            "Do not interact with this post."
        ),
    }

    save_analysis(
        result
    )

    statistics = (
        get_analysis_statistics()
    )

    assert "total" in statistics
    assert "high" in statistics
    assert "medium" in statistics
    assert "low" in statistics

    assert statistics["total"] >= 1
    assert statistics["high"] >= 1

def test_save_monitoring_cycle():
    cycle_id = save_monitoring_cycle(
        keywords=[
            "phishing",
            "scam",
        ],
        search_type="RECENT",
        limit_per_keyword=10,
        posts_found=5,
        posts_analyzed=3,
        posts_skipped=2,
    )

    assert isinstance(
        cycle_id,
        int,
    )

    assert cycle_id > 0


def test_monitoring_cycle_history():
    save_monitoring_cycle(
        keywords=[
            "security alert",
        ],
        search_type="RECENT",
        limit_per_keyword=5,
        posts_found=2,
        posts_analyzed=1,
        posts_skipped=1,
    )

    history = (
        get_monitoring_cycle_history(
            limit=10
        )
    )

    assert isinstance(
        history,
        list,
    )

    assert len(history) >= 1

    latest = history[0]

    assert (
        "keywords"
        in latest
    )

    assert (
        "posts_analyzed"
        in latest
    )


def test_monitoring_cycle_statistics():
    save_monitoring_cycle(
        keywords=[
            "malware",
        ],
        search_type="RECENT",
        limit_per_keyword=5,
        posts_found=4,
        posts_analyzed=2,
        posts_skipped=2,
    )

    statistics = (
        get_monitoring_cycle_statistics()
    )

    assert (
        statistics["total_cycles"]
        >= 1
    )

    assert (
        statistics["posts_found"]
        >= 4
    )

    assert (
        statistics["posts_analyzed"]
        >= 2
    )