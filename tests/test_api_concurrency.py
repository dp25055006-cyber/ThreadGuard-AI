from concurrent.futures import ThreadPoolExecutor

from fastapi.testclient import TestClient

from app.main import app


client = TestClient(app)


def send_analysis(index: int):
    response = client.post(
        "/api/analyze",
        json={
            "post_text": f"Concurrency API test {index}"
        },
    )

    return response


def test_concurrent_api_analysis():
    with ThreadPoolExecutor(max_workers=5) as executor:
        responses = list(
            executor.map(
                send_analysis,
                range(5)
            )
        )

    assert len(responses) == 5

    for response in responses:
        assert response.status_code == 200

        data = response.json()

        assert "risk_score" in data
        assert "risk_level" in data
        assert "database_id" in data