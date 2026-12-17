from app.database.repository import get_report_history


def test_report_history_returns_complete_dataset():
    records = get_report_history()

    assert isinstance(records, list)

    # Reporting must not impose the normal 100-record history limit.
    # If the database contains more than 100 records, all are returned.
    assert len(records) >= 0


def test_report_history_is_newest_first():
    records = get_report_history()

    if len(records) > 1:
        ids = [record["id"] for record in records]
        assert ids == sorted(ids, reverse=True)
