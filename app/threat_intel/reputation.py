"""
ThreadGuard AI - Threat Intelligence Reputation Engine
"""

import os

import requests

from dotenv import load_dotenv

from app.threat_intel.indicator_db import (
    check_domain_reputation,
    check_url_reputation,
)

load_dotenv()


THREAT_INTEL_API_URL = os.getenv(
    "THREAT_INTEL_API_URL",
    ""
)

THREAT_INTEL_API_KEY = os.getenv(
    "THREAT_INTEL_API_KEY",
    ""
)

THREAT_INTEL_TIMEOUT = int(
    os.getenv(
        "THREAT_INTEL_TIMEOUT",
        "5"
    )
)


TRUSTED_DOMAINS = {
    "instagram.com",
    "facebook.com",
    "google.com",
    "microsoft.com",
    "apple.com",
    "paypal.com",
    "amazon.com",
    "linkedin.com",
}


def normalize_external_result(
    result: dict,
    indicator: str,
    indicator_type: str
) -> dict:
    """Normalize an external TI response."""

    reputation = str(
        result.get(
            "reputation",
            "UNKNOWN"
        )
    ).upper()

    severity = str(
        result.get(
            "severity",
            "NONE"
        )
    ).upper()

    if reputation not in {
        "MALICIOUS",
        "SUSPICIOUS",
        "TRUSTED",
        "UNKNOWN",
    }:
        reputation = "UNKNOWN"

    if severity not in {
        "HIGH",
        "MEDIUM",
        "LOW",
        "NONE",
    }:
        severity = "NONE"

    return {
        "found": reputation != "UNKNOWN",
        "indicator_type": indicator_type,
        "indicator": indicator,
        "reputation": reputation,
        "severity": severity,
        "source": result.get(
            "source",
            "External TI"
        ),
    }


class ExternalReputationProvider:
    """External threat-intelligence reputation provider."""

    def __init__(
        self,
        api_url: str,
        api_key: str,
        timeout: int = 5
    ):
        self.api_url = api_url
        self.api_key = api_key
        self.timeout = timeout

    def check_url(
        self,
        url: str
    ) -> dict:
        """Check URL reputation."""

        if not self.api_url or not self.api_key:
            return {
                "found": False,
                "reputation": "UNKNOWN",
                "severity": "NONE",
                "source": "External TI",
            }

        try:
            response = requests.get(
                self.api_url,
                params={
                    "url": url
                },
                headers={
                    "Authorization": (
                        f"Bearer {self.api_key}"
                    ),
                },
                timeout=self.timeout,
            )

            response.raise_for_status()

            return normalize_external_result(
                response.json(),
                url,
                "url"
            )

        except requests.Timeout:
            return {
                "found": False,
                "reputation": "UNKNOWN",
                "severity": "NONE",
                "source": "External TI",
                "error": "TIMEOUT",
            }

        except requests.RequestException:
            return {
                "found": False,
                "reputation": "UNKNOWN",
                "severity": "NONE",
                "source": "External TI",
                "error": "REQUEST_FAILED",
            }

    def check_domain(
        self,
        domain: str
    ) -> dict:
        """Check domain reputation."""

        if not self.api_url or not self.api_key:
            return {
                "found": False,
                "reputation": "UNKNOWN",
                "severity": "NONE",
                "source": "External TI",
            }

        try:
            response = requests.get(
                self.api_url,
                params={
                    "domain": domain
                },
                headers={
                    "Authorization": (
                        f"Bearer {self.api_key}"
                    ),
                },
                timeout=self.timeout,
            )

            response.raise_for_status()

            return normalize_external_result(
                response.json(),
                domain,
                "domain"
            )

        except requests.Timeout:
            return {
                "found": False,
                "reputation": "UNKNOWN",
                "severity": "NONE",
                "source": "External TI",
                "error": "TIMEOUT",
            }

        except requests.RequestException:
            return {
                "found": False,
                "reputation": "UNKNOWN",
                "severity": "NONE",
                "source": "External TI",
            }


def analyze_indicator(
    url: str,
    domain: str
) -> dict:
    """
    Analyze a URL and its domain using
    local threat-intelligence reputation data.
    """

    url_result = check_url_reputation(
        url
    )

    domain_result = check_domain_reputation(
        domain
    )

    indicators = []

    risk_score = 0

    # -------------------------------------------------
    # Known malicious URL
    # -------------------------------------------------

    if (
        url_result["found"]
        and url_result["reputation"]
        == "MALICIOUS"
    ):

        indicators.append(
            "The URL matches a known malicious "
            "URL in the local threat-intelligence "
            "database: "
            + url_result["indicator"]
            + "."
        )

        risk_score += 70

    # -------------------------------------------------
    # Known malicious domain
    # -------------------------------------------------

    if (
        domain_result["found"]
        and domain_result["reputation"]
        == "MALICIOUS"
    ):

        indicators.append(
            "The domain matches a known malicious "
            "domain in the local threat-intelligence "
            "database: "
            + domain_result["indicator"]
            + "."
        )

        risk_score += 60

    # -------------------------------------------------
    # Trusted domain
    # -------------------------------------------------

    domain_lower = domain.lower().strip()

    if domain_lower in TRUSTED_DOMAINS:

        if not domain_result["found"]:

            domain_result = {
                "found": True,
                "indicator_type": "domain",
                "indicator": domain_lower,
                "reputation": "TRUSTED",
                "severity": "NONE",
                "source": "ThreadGuard Trusted Domains",
            }

    risk_score = min(
        risk_score,
        100
    )

    if risk_score >= 70:
        risk_level = "HIGH"

    elif risk_score >= 30:
        risk_level = "MEDIUM"

    else:
        risk_level = "LOW"

    return {
        "url": url,
        "domain": domain,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "indicators": indicators,
        "url_reputation": url_result,
        "domain_reputation": domain_result,
    }