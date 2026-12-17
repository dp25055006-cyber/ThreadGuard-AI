"""
ThreadGuard AI - VirusTotal Threat Intelligence Provider
"""

import base64
import os

import requests

from dotenv import load_dotenv


load_dotenv()


VIRUSTOTAL_API_URL = os.getenv(
    "VIRUSTOTAL_API_URL",
    "https://www.virustotal.com/api/v3"
)

VIRUSTOTAL_API_KEY = os.getenv(
    "THREAT_INTEL_API_KEY",
    ""
)

VIRUSTOTAL_TIMEOUT = int(
    os.getenv(
        "THREAT_INTEL_TIMEOUT",
        "5"
    )
)


class VirusTotalProvider:
    """
    VirusTotal API v3 provider.

    Converts VirusTotal responses into the
    standard ThreadGuard TI format.
    """

    def __init__(
        self,
        api_key: str = VIRUSTOTAL_API_KEY,
        api_url: str = VIRUSTOTAL_API_URL,
        timeout: int = VIRUSTOTAL_TIMEOUT,
    ):
        self.api_key = api_key
        self.api_url = api_url.rstrip("/")
        self.timeout = timeout

    @property
    def configured(self) -> bool:
        """Return whether the API key is configured."""

        return bool(
            self.api_key
        )

    def _headers(self) -> dict:
        """Build VirusTotal API headers."""

        return {
            "accept": "application/json",
            "x-apikey": self.api_key,
        }

    @staticmethod
    def _classify_reputation(
        attributes: dict
    ) -> tuple[str, str]:
        """
        Convert VirusTotal statistics and reputation
        into ThreadGuard reputation/severity.
        """

        stats = attributes.get(
            "last_analysis_stats",
            {}
        )

        malicious = int(
            stats.get(
                "malicious",
                0
            )
        )

        suspicious = int(
            stats.get(
                "suspicious",
                0
            )
        )

        reputation = int(
            attributes.get(
                "reputation",
                0
            )
        )

        if malicious >= 3:
            return "MALICIOUS", "HIGH"

        if malicious >= 1:
            return "SUSPICIOUS", "MEDIUM"

        if suspicious >= 2:
            return "SUSPICIOUS", "MEDIUM"

        if reputation < -10:
            return "SUSPICIOUS", "MEDIUM"

        if reputation > 0:
            return "TRUSTED", "NONE"

        return "UNKNOWN", "NONE"

    def _unknown_result(
        self,
        indicator: str,
        indicator_type: str,
        error: str | None = None,
    ) -> dict:
        """Create a standard unknown result."""

        result = {
            "found": False,
            "indicator_type": indicator_type,
            "indicator": indicator,
            "reputation": "UNKNOWN",
            "severity": "NONE",
            "source": "VirusTotal",
        }

        if error:
            result["error"] = error

        return result

    def check_url(
        self,
        url: str
    ) -> dict:
        """Check a URL using VirusTotal."""

        if not self.configured:
            return self._unknown_result(
                url,
                "url",
            )

        try:
            url_id = (
                base64.urlsafe_b64encode(
                    url.encode()
                )
                .decode()
                .rstrip("=")
            )

            endpoint = (
                f"{self.api_url}/urls/{url_id}"
            )

            response = requests.get(
                endpoint,
                headers=self._headers(),
                timeout=self.timeout,
            )

            if response.status_code == 404:
                return self._unknown_result(
                    url,
                    "url",
                )

            response.raise_for_status()

            payload = response.json()

            attributes = (
                payload
                .get("data", {})
                .get("attributes", {})
            )

            reputation, severity = (
                self._classify_reputation(
                    attributes
                )
            )

            stats = attributes.get(
                "last_analysis_stats",
                {}
            )

            return {
                "found": reputation != "UNKNOWN",
                "indicator_type": "url",
                "indicator": url,
                "reputation": reputation,
                "severity": severity,
                "source": "VirusTotal",
                "malicious_detections": int(
                    stats.get(
                        "malicious",
                        0
                    )
                ),
                "suspicious_detections": int(
                    stats.get(
                        "suspicious",
                        0
                    )
                ),
                "harmless_detections": int(
                    stats.get(
                        "harmless",
                        0
                    )
                ),
                "undetected": int(
                    stats.get(
                        "undetected",
                        0
                    )
                ),
            }

        except requests.Timeout:
            return self._unknown_result(
                url,
                "url",
                "TIMEOUT",
            )

        except requests.RequestException:
            return self._unknown_result(
                url,
                "url",
                "REQUEST_FAILED",
            )

        except ValueError:
            return self._unknown_result(
                url,
                "url",
                "INVALID_RESPONSE",
            )

    def check_domain(
        self,
        domain: str
    ) -> dict:
        """Check a domain using VirusTotal."""

        if not self.configured:
            return self._unknown_result(
                domain,
                "domain",
            )

        try:
            endpoint = (
                f"{self.api_url}/domains/{domain}"
            )

            response = requests.get(
                endpoint,
                headers=self._headers(),
                timeout=self.timeout,
            )

            if response.status_code == 404:
                return self._unknown_result(
                    domain,
                    "domain",
                )

            response.raise_for_status()

            payload = response.json()

            attributes = (
                payload
                .get("data", {})
                .get("attributes", {})
            )

            reputation, severity = (
                self._classify_reputation(
                    attributes
                )
            )

            stats = attributes.get(
                "last_analysis_stats",
                {}
            )

            return {
                "found": reputation != "UNKNOWN",
                "indicator_type": "domain",
                "indicator": domain,
                "reputation": reputation,
                "severity": severity,
                "source": "VirusTotal",
                "malicious_detections": int(
                    stats.get(
                        "malicious",
                        0
                    )
                ),
                "suspicious_detections": int(
                    stats.get(
                        "suspicious",
                        0
                    )
                ),
                "harmless_detections": int(
                    stats.get(
                        "harmless",
                        0
                    )
                ),
                "undetected": int(
                    stats.get(
                        "undetected",
                        0
                    )
                ),
            }

        except requests.Timeout:
            return self._unknown_result(
                domain,
                "domain",
                "TIMEOUT",
            )

        except requests.RequestException:
            return self._unknown_result(
                domain,
                "domain",
                "REQUEST_FAILED",
            )

        except ValueError:
            return self._unknown_result(
                domain,
                "domain",
                "INVALID_RESPONSE",
            )