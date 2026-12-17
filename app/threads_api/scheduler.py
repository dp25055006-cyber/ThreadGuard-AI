"""
ThreadGuard AI - Threads Monitoring Scheduler
"""

import threading
from datetime import datetime, timezone

from app.threads_api.monitor_service import (
    ThreadsMonitorService,
)


DEFAULT_INTERVAL_SECONDS = 300


class ThreadsMonitorScheduler:
    """
    Runs the Threads monitoring service at
    a configurable interval.
    """

    def __init__(
        self,
        monitor_service: ThreadsMonitorService | None = None,
        interval_seconds: int = DEFAULT_INTERVAL_SECONDS,
    ):

        self.monitor_service = (
            monitor_service
            or ThreadsMonitorService()
        )

        if not isinstance(
            interval_seconds,
            int,
        ):
            raise TypeError(
                "Polling interval must be an integer."
            )

        if interval_seconds < 1:
            raise ValueError(
                "Polling interval must be at least 1 second."
            )

        self.interval_seconds = (
            interval_seconds
        )

        self._stop_event = (
            threading.Event()
        )

        self._thread = None

        self._running = False

        self.last_result = None

        self.last_error = None

        self.last_cycle_started_at = None

        self.last_cycle_completed_at = None

        self.last_cycle_status = "NOT_RUN"

    def _execute_cycle(self) -> dict:
        """
        Execute one monitoring cycle and update
        scheduler status.
        """

        self.last_cycle_started_at = (
            datetime.now(
                timezone.utc
            ).isoformat()
        )

        try:

            result = (
                self.monitor_service.run_cycle()
            )

            self.last_result = result

            self.last_error = None

            self.last_cycle_status = (
                "COMPLETED"
            )

            return result

        except Exception as exc:

            self.last_error = str(exc)

            self.last_cycle_status = (
                "FAILED"
            )

            raise

        finally:

            self.last_cycle_completed_at = (
                datetime.now(
                    timezone.utc
                ).isoformat()
            )

    def run_once(self) -> dict:
        """
        Execute one monitoring cycle immediately.

        The scheduler itself does not need to be
        running for this method.
        """

        return self._execute_cycle()

    def _run_loop(self) -> None:
        """
        Execute monitoring cycles until stopped.
        """

        self._running = True

        while not self._stop_event.is_set():

            try:

                self._execute_cycle()

            except Exception:
                pass

            self._stop_event.wait(
                self.interval_seconds
            )

        self._running = False

    def start(self) -> None:

        if self.is_running():
            return

        self._stop_event.clear()

        self._thread = threading.Thread(
            target=self._run_loop,
            daemon=True,
            name="ThreadGuardMonitor",
        )

        self._thread.start()

    def stop(self) -> None:

        self._stop_event.set()

        if (
            self._thread is not None
            and self._thread.is_alive()
        ):

            self._thread.join(
                timeout=2
            )

        self._running = False

    def is_running(self) -> bool:

        return (
            self._running
            and self._thread is not None
            and self._thread.is_alive()
        )

    def get_status(self) -> dict:

        last_result = (
            self.last_result
            or {}
        )

        return {
            "running": self.is_running(),
            "interval_seconds": (
                self.interval_seconds
            ),
            "last_cycle_status": (
                self.last_cycle_status
            ),
            "last_cycle_started_at": (
                self.last_cycle_started_at
            ),
            "last_cycle_completed_at": (
                self.last_cycle_completed_at
            ),
            "posts_found": (
                last_result.get(
                    "posts_found",
                    0,
                )
            ),
            "posts_analyzed": (
                last_result.get(
                    "posts_analyzed",
                    0,
                )
            ),
            "posts_skipped": (
                last_result.get(
                    "posts_skipped",
                    0,
                )
            ),
            "cycle_id": (
                last_result.get(
                    "cycle_id"
                )
            ),
            "last_error": (
                self.last_error
            ),
        }