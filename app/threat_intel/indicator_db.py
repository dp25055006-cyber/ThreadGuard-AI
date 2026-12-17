"""
ThreadGuard AI - Local Threat Intelligence Indicator Database

This database contains synthetic indicators for development and testing.
It is not intended to represent real malicious infrastructure.
"""

KNOWN_BAD_DOMAINS = {
    "login-security-check.example",
    "account-verification.example",
    "fake-giveaway.example",
    "crypto-investment.example",
}

KNOWN_BAD_URLS = {
    "https://login-security-check.example/verify",
    "https://account-verification.example/login",
    "https://fake-giveaway.example/claim",
    "https://crypto-investment.example/invest",
}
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

def normalize_domain(domain: str) -> str:
    """
    Normalize a domain name for comparison.
    """

    domain = domain.lower().strip()

    if domain.startswith("www."):
        domain = domain[4:]

    return domain


def normalize_url(url: str) -> str:
    """
    Normalize a URL for comparison.
    """

    return url.lower().strip().rstrip("/")


def check_domain_reputation(domain: str) -> dict:
    """
    Check whether a domain exists in the local threat-intelligence database.
    """

    normalized_domain = normalize_domain(domain)

    if normalized_domain in KNOWN_BAD_DOMAINS:
        return {
            "found": True,
            "indicator_type": "domain",
            "indicator": normalized_domain,
            "reputation": "MALICIOUS",
            "severity": "HIGH",
            "source": "ThreadGuard Local TI",
        }
        
    if normalized_domain in TRUSTED_DOMAINS:
        return {
            "found": True,
            "indicator_type": "domain",
            "indicator": normalized_domain,
            "reputation": "TRUSTED",
            "severity": "LOW",
            "source": "ThreadGuard Local TI",
        }
    return {
        "found": False,
        "indicator_type": "domain",
        "indicator": normalized_domain,
        "reputation": "UNKNOWN",
        "severity": "NONE",
        "source": "ThreadGuard Local TI",
    }


def check_url_reputation(url: str) -> dict:
    """
    Check whether a URL exists in the local threat-intelligence database.
    """

    normalized_url = normalize_url(url)

    if normalized_url in KNOWN_BAD_URLS:
        return {
            "found": True,
            "indicator_type": "url",
            "indicator": normalized_url,
            "reputation": "MALICIOUS",
            "severity": "HIGH",
            "source": "ThreadGuard Local TI",
        }

    return {
        "found": False,
        "indicator_type": "url",
        "indicator": normalized_url,
        "reputation": "UNKNOWN",
        "severity": "NONE",
        "source": "ThreadGuard Local TI",
    }