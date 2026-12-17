from concurrent.futures import ThreadPoolExecutor

from fastapi.testclient import TestClient

from app.main import app


client = TestClient(app)


def request_health(_):
    return client.get("/health")


def request_statistics(_):
    return client.get("/api/statistics")


def request_history(_):
    return client.get("/api/history?limit=100")


def test_health_load():
    with ThreadPoolExecutor(max_workers=5) as executor:
        responses = list(
            executor.map(
                request_health,
                range(20)
            )
        )

    assert len(responses) == 20

    for response in responses:
        assert response.status_code == 200


def test_statistics_load():
    with ThreadPoolExecutor(max_workers=5) as executor:
        responses = list(
            executor.map(
                request_statistics,
                range(20)
            )
        )

    assert len(responses) == 20

    for response in responses:
        assert response.status_code == 200

        data = response.json()

        assert "total" in data
        assert "high" in data
        assert "medium" in data
        assert "low" in data


def test_history_load():
    with ThreadPoolExecutor(max_workers=5) as executor:
        responses = list(
            executor.map(
                request_history,
                range(20)
            )
        )

    assert len(responses) == 20

    for response in responses:
        assert response.status_code == 200

        data = response.json()

        assert "count" in data
        assert "history" in data