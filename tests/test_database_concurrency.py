import threading

from app.database.database import initialize_database
from app.database.repository import save_analysis


def create_test_analysis(index: int) -> dict:
    return {
        "post_text": f"Concurrency test {index}",
        "risk_score": 20,
        "risk_level": "LOW",
        "ml_prediction": "SAFE",
        "ml_confidence": 0.90,
        "ti_score": 0,
        "recommendation": "Continue normal security precautions.",
        "risk_reasons": [],
    }


def test_concurrent_database_writes():
    initialize_database()

    errors = []
    results = []

    def worker(index: int):
        try:
            analysis_id = save_analysis(
                create_test_analysis(index)
            )
            results.append(analysis_id)
        except Exception as exc:
            errors.append(exc)

    threads = [
        threading.Thread(
            target=worker,
            args=(index,)
        )
        for index in range(10)
    ]

    for thread in threads:
        thread.start()

    for thread in threads:
        thread.join()

    assert not errors
    assert len(results) == 10
    assert len(set(results)) == 10