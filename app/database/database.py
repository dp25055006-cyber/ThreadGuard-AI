"""
ThreadGuard AI - SQLite Database Manager

Handles:
    - Database connection
    - Database initialization
    - Table creation
    - Configurable database path
"""


import os
import sqlite3
from pathlib import Path


# ---------------------------------------------------------
# Project paths
# ---------------------------------------------------------

PROJECT_ROOT = Path(
    __file__
).resolve().parents[2]

DATA_DIR = PROJECT_ROOT / "data"

DEFAULT_DATABASE_PATH = (
    DATA_DIR / "threadguard.db"
)


# ---------------------------------------------------------
# Database connection
# ---------------------------------------------------------

def get_database_path() -> Path:
    """
    Return the configured database path.

    THREADGUARD_DB_PATH can be used to override
    the default location.
    """

    configured_path = os.getenv(
        "THREADGUARD_DB_PATH"
    )

    if configured_path:
        return Path(
            configured_path
        )

    return DEFAULT_DATABASE_PATH


def get_connection() -> sqlite3.Connection:
    database_path = get_database_path()
    database_path.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(
        database_path,
        timeout=10
    )

    connection.row_factory = sqlite3.Row

    return connection


# ---------------------------------------------------------
# Database initialization
# ---------------------------------------------------------

def initialize_database() -> None:
    """
    Create all required database tables.
    """

    connection = get_connection()
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("PRAGMA synchronous=NORMAL")
    cursor = connection.cursor()

    # -----------------------------------------------------
    # Analysis history
    # -----------------------------------------------------

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS analyses (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            post_text TEXT NOT NULL,

            risk_score INTEGER NOT NULL,

            risk_level TEXT NOT NULL,

            ml_prediction TEXT,

            ml_confidence REAL,

            ti_score INTEGER,

            recommendation TEXT,

            risk_reasons TEXT,

            created_at TEXT NOT NULL
        )
        """
    )

    # -----------------------------------------------------
    # Analysis indexes
    # -----------------------------------------------------

    cursor.execute(
        """
        CREATE INDEX IF NOT EXISTS
        idx_analyses_created_at
        ON analyses(created_at)
        """
    )

    cursor.execute(
        """
        CREATE INDEX IF NOT EXISTS
        idx_analyses_risk_level
        ON analyses(risk_level)
        """
    )

    # -----------------------------------------------------
    # Threads post metadata
    # -----------------------------------------------------

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS
        thread_metadata (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            threads_post_id TEXT NOT NULL UNIQUE,

            username TEXT,

            permalink TEXT,

            timestamp TEXT,

            media_type TEXT,

            media_product_type TEXT,

            analysis_id INTEGER,

            created_at TEXT NOT NULL,

            FOREIGN KEY (
                analysis_id
            )
            REFERENCES analyses(id)
        )
        """
    )

    # -----------------------------------------------------
    # Thread metadata indexes
    # -----------------------------------------------------

    cursor.execute(
        """
        CREATE INDEX IF NOT EXISTS
        idx_thread_metadata_username
        ON thread_metadata(username)
        """
    )

    cursor.execute(
        """
        CREATE INDEX IF NOT EXISTS
        idx_thread_metadata_threads_post_id
        ON thread_metadata(threads_post_id)
        """
    )

    cursor.execute(
        """
        CREATE INDEX IF NOT EXISTS
        idx_thread_metadata_analysis_id
        ON thread_metadata(analysis_id)
        """
    )

    # -----------------------------------------------------
    # Processed Threads posts
    # -----------------------------------------------------

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS
        processed_threads_posts (

            threads_post_id TEXT PRIMARY KEY,

            analysis_id INTEGER,

            processed_at TEXT NOT NULL,

            FOREIGN KEY (
                analysis_id
            )
            REFERENCES analyses(id)
        )
        """
    )

    cursor.execute(
        """
        CREATE INDEX IF NOT EXISTS
        idx_processed_threads_posts_processed_at
        ON processed_threads_posts(processed_at)
        """
    )

    # -----------------------------------------------------
    # Monitoring cycle history
    # -----------------------------------------------------

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS
        monitoring_cycles (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            started_at TEXT NOT NULL,

            completed_at TEXT NOT NULL,

            keywords TEXT NOT NULL,

            search_type TEXT NOT NULL,

            limit_per_keyword INTEGER NOT NULL,

            posts_found INTEGER NOT NULL,

            posts_analyzed INTEGER NOT NULL,

            posts_skipped INTEGER NOT NULL,

            status TEXT NOT NULL,

            error_message TEXT
        )
        """
    )

    # -----------------------------------------------------
    # Monitoring cycle indexes
    # -----------------------------------------------------

    cursor.execute(
        """
        CREATE INDEX IF NOT EXISTS
        idx_monitoring_cycles_started_at
        ON monitoring_cycles(started_at)
        """
    )

    cursor.execute(
        """
        CREATE INDEX IF NOT EXISTS
        idx_monitoring_cycles_status
        ON monitoring_cycles(status)
        """
    )

    connection.commit()

    connection.close()