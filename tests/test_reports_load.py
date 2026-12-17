from concurrent.futures import ThreadPoolExecutor

from fastapi.testclient import TestClient

from app.main import app


client = TestClient(app)


def request_reports(_):
    return client.get("/api/reports")


def test_reports_load():
    with ThreadPoolExecutor(max_workers=5) as executor:
        responses = list(
            executor.map(
                request_reports,
                range(20)
            )
        )

    assert len(responses) == 20

    for response in responses:
        assert response.status_code == 200

        data = response.json()

        assert "count" in data
        assert "reports" in data
        assert data["count"] == len(data["reports"])