"""
ThreadGuard AI - Threads Monitoring API
"""

import threading

from fastapi import (
    APIRouter,
    HTTPException,
)

from app.database.repository import (
    get_monitoring_cycle_history,
    get_monitoring_cycle_statistics,
)

from app.threads_api.monitor import (
    ThreadsMonitorConfig,
)

from app.threads_api.monitor_service import (
    ThreadsMonitorService,
)

from app.threads_api.scheduler import (
    ThreadsMonitorScheduler,
)


router = APIRouter(
    prefix="/api/monitor",
    tags=["Monitoring"],
)


monitor_config = ThreadsMonitorConfig()

monitor_scheduler = ThreadsMonitorScheduler()


# ---------------------------------------------------------
# Bounded authenticated-user Threads monitoring
# ---------------------------------------------------------

my_threads_once_lock = threading.Lock()

my_threads_once_state = {
    "running": False,
    "status": "NOT_STARTED",
    "result": None,
    "error": None,
}


def _run_my_threads_once(
    duration_seconds: int,
    poll_interval_seconds: int,
) -> None:
    """Run bounded monitoring in a background thread."""

    global my_threads_once_state

    try:
        service = ThreadsMonitorService(
            config=monitor_config
        )

        result = service.monitor_my_threads_once(
            duration_seconds=duration_seconds,
            poll_interval_seconds=poll_interval_seconds,
        )

        with my_threads_once_lock:
            my_threads_once_state = {
                "running": False,
                "status": "COMPLETED",
                "result": result,
                "error": None,
            }

    except Exception as exc:
        with my_threads_once_lock:
            my_threads_once_state = {
                "running": False,
                "status": "FAILED",
                "result": None,
                "error": str(exc),
            }


def get_monitoring_health(
    monitoring: dict,
) -> str:

    if (
        monitoring["last_cycle_status"]
        == "FAILED"
    ):
        return "DEGRADED"

    if monitoring["running"]:
        return "ONLINE"

    if (
        monitoring["last_cycle_status"]
        == "COMPLETED"
    ):
        return "STOPPED"

    return "NOT_STARTED"


@router.get("/status")
def monitor_status():

    monitoring = (
        monitor_scheduler.get_status()
    )

    health = get_monitoring_health(
        monitoring
    )

    return {
        "status": "success",
        "health": health,
        "monitoring": monitoring,
    }


@router.get("/config")
def get_monitor_config():

    return {
        "status": "success",
        "config": monitor_config.to_dict(),
        "scheduler": {
            "interval_seconds": (
                monitor_scheduler.interval_seconds
            ),
        },
    }


@router.put("/config")
def update_monitor_config(
    keywords: list[str] | None = None,
    search_type: str | None = None,
    limit: int | None = None,
    interval_seconds: int | None = None,
):

    global monitor_config
    global monitor_scheduler

    current = monitor_config.to_dict()

    new_keywords = (
        keywords
        if keywords is not None
        else current["keywords"]
    )

    new_search_type = (
        search_type
        if search_type is not None
        else current["search_type"]
    )

    new_limit = (
        limit
        if limit is not None
        else current["limit"]
    )

    try:

        updated_config = (
            ThreadsMonitorConfig(
                keywords=new_keywords,
                search_type=new_search_type,
                limit=new_limit,
            )
        )

        if interval_seconds is None:

            new_interval = (
                monitor_scheduler.interval_seconds
            )

        else:

            new_interval = interval_seconds

        if (
            not isinstance(
                new_interval,
                int,
            )
            or new_interval < 1
        ):

            raise ValueError(
                "Polling interval must be at least 1 second."
            )

    except (
        TypeError,
        ValueError,
    ) as exc:

        raise HTTPException(
            status_code=400,
            detail=str(exc),
        )

    was_running = (
        monitor_scheduler.is_running()
    )

    if was_running:

        monitor_scheduler.stop()

    monitor_config = updated_config

    monitor_scheduler = (
        ThreadsMonitorScheduler(
            monitor_service=(
                ThreadsMonitorService(
                    config=monitor_config
                )
            ),
            interval_seconds=new_interval,
        )
    )

    if was_running:

        monitor_scheduler.start()

    return {
        "status": "success",
        "message": (
            "Monitoring configuration updated."
        ),
        "config": monitor_config.to_dict(),
        "scheduler": {
            "interval_seconds": (
                monitor_scheduler.interval_seconds
            ),
            "running": (
                monitor_scheduler.is_running()
            ),
        },
    }


@router.post("/start")
def start_monitor():

    if monitor_scheduler.is_running():

        return {
            "status": "already_running",
            "monitoring": (
                monitor_scheduler.get_status()
            ),
        }

    monitor_scheduler.start()

    return {
        "status": "started",
        "monitoring": (
            monitor_scheduler.get_status()
        ),
    }


@router.post("/stop")
def stop_monitor():

    monitor_scheduler.stop()

    return {
        "status": "stopped",
        "monitoring": (
            monitor_scheduler.get_status()
        ),
    }


@router.post("/cycle")
def run_monitor_cycle():

    try:

        result = (
            monitor_scheduler.run_once()
        )

        return {
            "status": "success",
            "result": result,
            "monitoring": (
                monitor_scheduler.get_status()
            ),
        }

    except Exception as exc:

        raise HTTPException(
            status_code=500,
            detail=str(exc),
        )


@router.post("/my-threads-once/start")
def start_my_threads_once(
    duration_seconds: int = 180,
    poll_interval_seconds: int = 10,
):
    """
    Start a bounded monitor for the authenticated user's
    own Threads posts. Returns immediately; poll the
    corresponding status endpoint for progress/results.
    """

    global my_threads_once_state

    if duration_seconds < 1 or duration_seconds > 900:
        raise HTTPException(
            status_code=400,
            detail="duration_seconds must be between 1 and 900.",
        )

    if poll_interval_seconds < 1 or poll_interval_seconds > 60:
        raise HTTPException(
            status_code=400,
            detail="poll_interval_seconds must be between 1 and 60.",
        )

    with my_threads_once_lock:
        if my_threads_once_state["running"]:
            raise HTTPException(
                status_code=409,
                detail="One-time own-Threads monitoring is already running.",
            )

        my_threads_once_state = {
            "running": True,
            "status": "RUNNING",
            "result": None,
            "error": None,
        }

    worker = threading.Thread(
        target=_run_my_threads_once,
        args=(
            duration_seconds,
            poll_interval_seconds,
        ),
        daemon=True,
    )
    worker.start()

    return {
        "status": "started",
        "message": (
            "One-time monitoring started. "
            "Publish your own Threads post during the monitoring window."
        ),
        "duration_seconds": duration_seconds,
        "poll_interval_seconds": poll_interval_seconds,
        "status_endpoint": "/api/monitor/my-threads-once/status",
    }

def _format_my_threads_once_result(state: dict) -> dict:
    """Return a concise one-time monitoring summary."""

    result = state.get("result") or {}

    detected_posts = [
        {
            "Username": post.get("username"),
            "Post Content": post.get("text"),
        }
        for post in result.get("detected_posts", [])
        if post.get("text")
    ]

    return {
        "Status": state.get("status"),
        "Monitoring Time": result.get("duration_seconds"),
        "Posts Analyzed": result.get("posts_analyzed", 0),
        "Posts Skipped": result.get("posts_skipped", 0),
        "Error": state.get("error"),
        "Detected Posts": detected_posts,
    }

@router.get("/my-threads-once/status")
def get_my_threads_once_status():

    with my_threads_once_lock:
        state = my_threads_once_state.copy()

    if state.get("status") in ("NOT_STARTED", "RUNNING"):
        return {
            "status": "success",
            "monitoring": {
                "Status": state.get("status"),
            },
        }

    return {
        "status": "success",
        "monitoring": _format_my_threads_once_result(state),
        "message": "Now you can check ThreadGuard AI dashboard.",
    }

@router.get("/history")
def monitor_history(
    limit: int = 20,
):

    if limit < 1 or limit > 100:

        raise HTTPException(
            status_code=400,
            detail=(
                "limit must be between 1 and 100."
            ),
        )

    try:

        history = (
            get_monitoring_cycle_history(
                limit=limit
            )
        )

        return {
            "status": "success",
            "history": history,
        }

    except Exception as exc:

        raise HTTPException(
            status_code=500,
            detail=str(exc),
        )


@router.get("/statistics")
def monitor_statistics():

    try:

        statistics = (
            get_monitoring_cycle_statistics()
        )

        return {
            "status": "success",
            "statistics": statistics,
        }

    except Exception as exc:

        raise HTTPException(
            status_code=500,
            detail=str(exc),
        )
