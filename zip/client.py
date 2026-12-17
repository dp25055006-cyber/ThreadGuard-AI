"""
ThreadGuard AI - Threads API Client

Handles authenticated HTTP communication with
the Threads Graph API.
"""

import os

import requests
from dotenv import load_dotenv


load_dotenv()


DEFAULT_BASE_URL = (
    "https://graph.threads.net"
)


class ThreadsAPIError(Exception):
    """
    Represents an error returned by the Threads API.
    """

    pass


class ThreadsAPIClient:
    """
    Basic client for the Threads Graph API.
    """

    def __init__(
        self,
        access_token: str | None = "",
        base_url: str | None = None,
        timeout: int = 15,
    ):
        if access_token is None:
            self.access_token = ""
        elif access_token:
            self.access_token = access_token.strip()
        else:
            self.access_token = os.getenv(
                "THREADS_ACCESS_TOKEN",
                "",
            ).strip()

        self.base_url = (
            base_url
            or os.getenv(
                "THREADS_API_BASE_URL",
                DEFAULT_BASE_URL,
            )
        ).rstrip("/")

        self.timeout = timeout

    def _require_token(self) -> None:
        """
        Make sure an access token is available.
        """

        if not self.access_token:
            raise ThreadsAPIError(
                "THREADS_ACCESS_TOKEN is not configured."
            )

    def _build_error_message(
        self,
        status_code: int,
        error_data: dict | None,
        response_text: str = "",
    ) -> str:
        """
        Build a useful and safe API error message.
        """

        error_data = error_data or {}

        error_object = error_data.get(
            "error",
            {},
        )

        if isinstance(error_object, dict):
            message = error_object.get(
                "message"
            )
            error_code = error_object.get(
                "code"
            )
            error_type = error_object.get(
                "type"
            )

            details = []

            if error_code is not None:
                details.append(
                    f"code={error_code}"
                )

            if error_type:
                details.append(
                    f"type={error_type}"
                )

            if message:
                details.append(message)

            if details:
                return (
                    f"Threads API returned HTTP "
                    f"{status_code}: "
                    + " | ".join(details)
                )

        message = error_data.get(
            "message"
        )

        if message:
            return (
                f"Threads API returned HTTP "
                f"{status_code}: {message}"
            )

        if response_text:
            return (
                f"Threads API returned HTTP "
                f"{status_code}: {response_text}"
            )

        return (
            f"Threads API returned HTTP "
            f"{status_code}."
        )

    def _handle_http_error(
        self,
        response: requests.Response,
    ) -> None:
        """
        Convert HTTP errors into clear ThreadsAPIError messages.
        """

        try:
            error_data = response.json()
        except ValueError:
            error_data = {}

        status_code = response.status_code

        if status_code == 400:
            message = self._build_error_message(
                status_code,
                error_data,
                response.text,
            )
            raise ThreadsAPIError(
                f"Bad request. {message}"
            )

        if status_code == 401:
            raise ThreadsAPIError(
                "Authentication failed. "
                "The Threads access token may be "
                "invalid, expired, or revoked."
            )

        if status_code == 403:
            raise ThreadsAPIError(
                "Permission denied. "
                "The Threads access token may not "
                "have the required permission."
            )

        if status_code == 404:
            raise ThreadsAPIError(
                "Threads API endpoint or resource "
                "was not found."
            )

        if status_code == 429:
            raise ThreadsAPIError(
                "Threads API rate limit exceeded. "
                "Please retry later."
            )

        if 500 <= status_code <= 599:
            message = self._build_error_message(
                status_code,
                error_data,
                response.text,
            )
            raise ThreadsAPIError(
                f"Threads API server error. "
                f"{message}"
            )

        raise ThreadsAPIError(
            self._build_error_message(
                status_code,
                error_data,
                response.text,
            )
        )

    def get(
        self,
        endpoint: str,
        params: dict | None = None,
    ) -> dict:
        """
        Send an authenticated GET request.
        """

        self._require_token()

        endpoint = endpoint.lstrip("/")

        url = f"{self.base_url}/{endpoint}"

        request_params = dict(
            params or {}
        )

        request_params[
            "access_token"
        ] = self.access_token

        try:

            response = requests.get(
                url,
                params=request_params,
                timeout=self.timeout,
            )

        except requests.Timeout as exc:

            raise ThreadsAPIError(
                "Threads API request timed out."
            ) from exc

        except requests.ConnectionError as exc:

            raise ThreadsAPIError(
                "Unable to connect to the "
                "Threads API."
            ) from exc

        except requests.RequestException as exc:

            raise ThreadsAPIError(
                f"Threads API request failed: {exc}"
            ) from exc

        if not response.ok:
            self._handle_http_error(
                response
            )

        try:

            data = response.json()

        except ValueError as exc:

            raise ThreadsAPIError(
                "Threads API returned invalid JSON."
            ) from exc

        if not isinstance(data, dict):

            raise ThreadsAPIError(
                "Threads API returned an invalid "
                "response format."
            )

        return data