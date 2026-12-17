"""
ThreadGuard AI - Threads OAuth Helpers
"""

import os
from urllib.parse import urlencode

import requests
from dotenv import load_dotenv, set_key


load_dotenv()


THREADS_OAUTH_AUTHORIZE_URL = (
    "https://threads.net/oauth/authorize"
)

THREADS_OAUTH_TOKEN_URL = (
    "https://graph.threads.net/oauth/access_token"
)

THREADS_LONG_LIVED_TOKEN_URL = (
    "https://graph.threads.net/access_token"
)

THREADS_TOKEN_REFRESH_URL = (
    "https://graph.threads.net/refresh_access_token"
)


# Required Threads API permissions
DEFAULT_SCOPE = (
    "threads_basic,"
    "threads_keyword_search,"
    "threads_profile_discovery"
)


def get_threads_app_id() -> str:
    app_id = os.getenv("THREADS_APP_ID", "").strip()

    if not app_id:
        raise ValueError(
            "THREADS_APP_ID is not configured."
        )

    return app_id


def get_threads_redirect_uri() -> str:
    redirect_uri = os.getenv(
        "THREADS_REDIRECT_URI",
        "",
    ).strip()

    if not redirect_uri:
        raise ValueError(
            "THREADS_REDIRECT_URI is not configured."
        )

    return redirect_uri


def save_threads_access_token(access_token: str) -> None:
    """Save the Threads access token to the local .env file."""

    token = access_token.strip()

    if not token:
        raise ValueError(
            "Threads access token cannot be empty."
        )

    env_path = os.path.abspath(".env")

    set_key(
        env_path,
        "THREADS_ACCESS_TOKEN",
        token,
    )

    os.environ["THREADS_ACCESS_TOKEN"] = token


def build_threads_authorization_url(
    scope: str = DEFAULT_SCOPE,
) -> str:
    app_id = get_threads_app_id()
    redirect_uri = get_threads_redirect_uri()

    if not scope.strip():
        raise ValueError(
            "Threads OAuth scope cannot be empty."
        )

    params = {
        "client_id": app_id,
        "redirect_uri": redirect_uri,
        "scope": scope,
        "response_type": "code",
    }

    return (
        f"{THREADS_OAUTH_AUTHORIZE_URL}?"
        f"{urlencode(params)}"
    )


def exchange_code_for_token(
    code: str,
) -> dict:
    app_id = get_threads_app_id()

    app_secret = os.getenv(
        "THREADS_APP_SECRET",
        "",
    ).strip()

    redirect_uri = get_threads_redirect_uri()

    if not app_secret:
        raise ValueError(
            "THREADS_APP_SECRET is not configured."
        )

    if not code.strip():
        raise ValueError(
            "Authorization code cannot be empty."
        )

    response = requests.post(
        THREADS_OAUTH_TOKEN_URL,
        params={
            "client_id": app_id,
            "client_secret": app_secret,
            "code": code,
            "grant_type": "authorization_code",
            "redirect_uri": redirect_uri,
        },
        timeout=int(
            os.getenv(
                "THREADS_API_TIMEOUT",
                "15",
            )
        ),
    )

    if not response.ok:
        try:
            error_data = response.json()
        except ValueError:
            error_data = {
                "message": response.text
            }

        raise RuntimeError(
            "Threads OAuth token exchange failed: "
            f"HTTP {response.status_code}: "
            f"{error_data}"
        )

    try:
        return response.json()
    except ValueError as exc:
        raise RuntimeError(
            "Threads OAuth returned invalid JSON."
        ) from exc


def exchange_for_long_lived_token(
    access_token: str,
) -> dict:
    """Exchange a short-lived Threads token for a long-lived token."""

    token = access_token.strip()

    if not token:
        raise ValueError(
            "Threads access token cannot be empty."
        )

    response = requests.get(
        THREADS_LONG_LIVED_TOKEN_URL,
        params={
            "grant_type": "th_exchange_token",
            "client_secret": os.getenv(
                "THREADS_APP_SECRET",
                "",
            ).strip(),
            "access_token": token,
        },
        timeout=int(
            os.getenv(
                "THREADS_API_TIMEOUT",
                "15",
            )
        ),
    )

    if not response.ok:
        try:
            error_data = response.json()
        except ValueError:
            error_data = {
                "message": response.text
            }

        raise RuntimeError(
            "Threads long-lived token exchange failed: "
            f"HTTP {response.status_code}: "
            f"{error_data}"
        )

    try:
        return response.json()
    except ValueError as exc:
        raise RuntimeError(
            "Threads long-lived token exchange returned invalid JSON."
        ) from exc


def refresh_long_lived_token(
    access_token: str,
) -> dict:
    """Refresh a long-lived Threads user access token."""

    token = access_token.strip()

    if not token:
        raise ValueError(
            "Threads access token cannot be empty."
        )

    response = requests.get(
        THREADS_TOKEN_REFRESH_URL,
        params={
            "grant_type": "th_refresh_token",
            "access_token": token,
        },
        timeout=int(
            os.getenv(
                "THREADS_API_TIMEOUT",
                "15",
            )
        ),
    )

    if not response.ok:
        try:
            error_data = response.json()
        except ValueError:
            error_data = {
                "message": response.text
            }

        raise RuntimeError(
            "Threads token refresh failed: "
            f"HTTP {response.status_code}: "
            f"{error_data}"
        )

    try:
        return response.json()
    except ValueError as exc:
        raise RuntimeError(
            "Threads token refresh returned invalid JSON."
        ) from exc