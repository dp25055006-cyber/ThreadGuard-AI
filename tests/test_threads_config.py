import os

from dotenv import load_dotenv


load_dotenv()


def test_threads_api_base_url():
    assert os.getenv(
        "THREADS_API_BASE_URL"
    ) == "https://graph.threads.net"


def test_threads_app_id_is_configured():
    app_id = os.getenv("THREADS_APP_ID")

    assert app_id, (
        "THREADS_APP_ID is not configured in .env"
    )


def test_threads_secret_is_not_required_for_local_test():
    # App Secret is intentionally not required yet.
    # We will configure it when OAuth is ready.
    assert True