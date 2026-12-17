"""
Tests for ThreadGuard monitoring API.
"""


from fastapi.testclient import TestClient

from app.main import app

from app.threads_api import monitor_api


client = TestClient(app)


def test_monitor_status():

    monitor_api.monitor_scheduler.stop()

    response = client.get(
        "/api/monitor/status"
    )

    assert response.status_code == 200

    data = response.json()

    assert data["status"] == "success"

    assert (
        "health"
        in data
    )

    assert (
        "monitoring"
        in data
    )

    assert (
        data["monitoring"]["running"]
        is False
    )


def test_monitor_start_and_stop(
    monkeypatch,
):

    class FakeScheduler:

        def __init__(self):

            self.running = False

        def start(self):

            self.running = True

        def stop(self):

            self.running = False

        def is_running(self):

            return self.running

        def get_status(self):

            return {
                "running": self.running,
                "interval_seconds": 300,
                "last_cycle_status": (
                    "NOT_RUN"
                ),
                "last_cycle_started_at": None,
                "last_cycle_completed_at": None,
                "posts_found": 0,
                "posts_analyzed": 0,
                "posts_skipped": 0,
                "cycle_id": None,
                "last_error": None,
            }

    fake_scheduler = FakeScheduler()

    monkeypatch.setattr(
        monitor_api,
        "monitor_scheduler",
        fake_scheduler,
    )

    start_response = client.post(
        "/api/monitor/start"
    )

    assert (
        start_response.status_code
        == 200
    )

    start_data = (
        start_response.json()
    )

    assert (
        start_data["status"]
        == "started"
    )

    assert (
        start_data["monitoring"]["running"]
        is True
    )

    stop_response = client.post(
        "/api/monitor/stop"
    )

    assert (
        stop_response.status_code
        == 200
    )

    stop_data = (
        stop_response.json()
    )

    assert (
        stop_data["status"]
        == "stopped"
    )

    assert (
        stop_data["monitoring"]["running"]
        is False
    )


def test_monitor_history_limit_validation():

    response = client.get(
        "/api/monitor/history?limit=0"
    )

    assert response.status_code == 400


def test_monitor_history_max_limit_validation():

    response = client.get(
        "/api/monitor/history?limit=101"
    )

    assert response.status_code == 400


def test_monitor_statistics():

    response = client.get(
        "/api/monitor/statistics"
    )

    assert response.status_code == 200

    data = response.json()

    assert data["status"] == "success"

    assert (
        "statistics"
        in data
    )