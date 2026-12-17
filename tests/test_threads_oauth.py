import os

from dotenv import load_dotenv

from app.threads_api.oauth import (
    THREADS_OAUTH_AUTHORIZE_URL,
    THREADS_OAUTH_TOKEN_URL,
    build_threads_authorization_url,
)
from app.threads_api.oauth import (
    THREADS_OAUTH_AUTHORIZE_URL,
    THREADS_OAUTH_TOKEN_URL,
    build_threads_authorization_url,
    save_threads_access_token,
)
from app.threads_api.oauth import (
    THREADS_LONG_LIVED_TOKEN_URL,
)
from app.threads_api.oauth import (
    THREADS_TOKEN_REFRESH_URL,
)
def test_threads_refresh_token_endpoint():
    assert (
        THREADS_TOKEN_REFRESH_URL
        == "https://graph.threads.net/refresh_access_token"
    )

def test_threads_long_lived_token_endpoint():
    assert (
        THREADS_LONG_LIVED_TOKEN_URL
        == "https://graph.threads.net/access_token"
    )
load_dotenv()


def test_threads_authorization_endpoint():
    assert (
        THREADS_OAUTH_AUTHORIZE_URL
        == "https://threads.net/oauth/authorize"
    )


def test_threads_token_endpoint():
    assert (
        THREADS_OAUTH_TOKEN_URL
        == "https://graph.threads.net/oauth/access_token"
    )


def test_threads_authorization_url_requires_redirect_uri():
    os.environ["THREADS_APP_ID"] = "test-app-id"
    os.environ["THREADS_REDIRECT_URI"] = (
        "https://example.com/auth/threads/callback"
    )

    url = build_threads_authorization_url()

    assert "client_id=test-app-id" in url
    assert "response_type=code" in url
    assert "scope=threads_basic" in url
    assert (
        "redirect_uri=https%3A%2F%2Fexample.com%2Fauth%2Fthreads%2Fcallback"
        in url
    )

def test_save_threads_access_token(monkeypatch, tmp_path):
    env_file = tmp_path / ".env"

    monkeypatch.chdir(tmp_path)

    save_threads_access_token("test-access-token")

    assert os.environ["THREADS_ACCESS_TOKEN"] == "test-access-token"
    assert "THREADS_ACCESS_TOKEN" in env_file.read_text()