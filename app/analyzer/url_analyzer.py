import re
from urllib.parse import urlparse
from Levenshtein import distance
import ipaddress

# ---------------------------------------------------------
# Configuration
# ---------------------------------------------------------

SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "is.gd",
    "cutt.ly",
    "rb.gy",
}


SUSPICIOUS_TLDS = {
    ".xyz",
    ".top",
    ".click",
    ".buzz",
    ".tk",
    ".ml",
    ".ga",
    ".cf",
}

SUSPICIOUS_URL_WORDS = {
    # Authentication / account
    "login",
    "signin",
    "sign-in",
    "log-in",
    "verify",
    "verification",
    "validate",
    "validation",
    "confirm",
    "confirmation",
    "authenticate",
    "authentication",
    "account",
    "profile",
    "credential",
    "credentials",
    "password",
    "passwd",
    "reset-password",
    "password-reset",

    # Security / access
    "secure",
    "security",
    "security-check",
    "security-alert",
    "suspicious-activity",
    "unusual-activity",
    "account-check",
    "identity-check",
    "identity-verification",
    "access",
    "unlock",
    "locked",
    "suspended",
    "restore",
    "recovery",

    # Payment / financial
    "payment",
    "billing",
    "invoice",
    "refund",
    "wallet",
    "bank",
    "card",
    "credit-card",
    "debit-card",
    "transaction",
    "transfer",

    # Verification codes
    "otp",
    "one-time-password",
    "verification-code",
    "security-code",

    # Common malicious actions
    "download",
    "install",
    "update",
    "claim",
    "reward",
    "prize",
    "giveaway",
    "bonus",
    "free",
    "offer",
}


PROTECTED_BRANDS = {
    "instagram": "instagram.com",
    "facebook": "facebook.com",
    "google": "google.com",
    "microsoft": "microsoft.com",
    "apple": "apple.com",
    "paypal": "paypal.com",
    "amazon": "amazon.com",
    "linkedin": "linkedin.com",
    "twitter": "twitter.com",
}


# ---------------------------------------------------------
# Helper functions
# ---------------------------------------------------------

def is_ip_address(hostname: str) -> bool:
    """Check whether a hostname is an IPv4 address."""

    ip_pattern = r"^(?:\d{1,3}\.){3}\d{1,3}$"

    return bool(re.match(ip_pattern, hostname))


def calculate_domain_similarity(
    domain: str,
    legitimate_domain: str
) -> float:
    """
    Calculate similarity between two domains.

    Returns a value between 0 and 1.
    """

    domain = domain.lower()
    legitimate_domain = legitimate_domain.lower()

    max_length = max(
        len(domain),
        len(legitimate_domain)
    )

    if max_length == 0:
        return 0.0

    edit_distance = distance(
        domain,
        legitimate_domain
    )

    similarity = 1 - (
        edit_distance / max_length
    )

    return round(similarity, 2)


def detect_suspicious_hostname(hostname: str) -> list:
    """Detect suspicious hostname characteristics."""

    indicators = []

    if "xn--" in hostname.lower():
        indicators.append(
            "Hostname contains Punycode"
        )

    if re.search(
        r"[^a-zA-Z0-9.\-]",
        hostname
    ):
        indicators.append(
            "Hostname contains unusual characters"
        )

    if (
        "--" in hostname
        and "xn--" not in hostname.lower()
    ):
        indicators.append(
            "Hostname contains consecutive hyphens"
        )

    return indicators


def detect_url_obfuscation(
    url: str,
    parsed_url
) -> list:
    """Detect URL obfuscation characteristics."""

    indicators = []

    if "%" in url:
        indicators.append(
            "URL contains percent-encoded characters"
        )

    if parsed_url.username is not None:
        indicators.append(
            "URL contains embedded user information"
        )

    if (
        parsed_url.port is not None
        and parsed_url.port not in {80, 443}
    ):
        indicators.append(
            f"URL uses a non-standard port: {parsed_url.port}"
        )

    if "@" in url:
        indicators.append(
            "URL contains @ symbol"
        )

    if len(url) > 200:
        indicators.append(
            "URL is unusually long"
        )

    return indicators


# ---------------------------------------------------------
# Main URL analysis
# ---------------------------------------------------------
def extract_url_features(url: str) -> dict:
    """Extract structural features from a URL."""

    try:
        parsed = urlparse(url)
        hostname = parsed.hostname or ""

        try:
            ipaddress.ip_address(hostname)
            is_ip_address = True
        except ValueError:
            is_ip_address = False

        return {
            "url_length": len(url),
            "domain": hostname,
            "path": parsed.path,
            "query": parsed.query,
            "subdomain_count": max(
                len(hostname.split(".")) - 2,
                0
            ),
            "dot_count": hostname.count("."),
            "hyphen_count": hostname.count("-"),
            "query_parameter_count": (
                len(parsed.query.split("&"))
                if parsed.query
                else 0
            ),
            "is_ip_address": is_ip_address,
        }

    except Exception:
        return {
            "url_length": len(url),
            "domain": "",
            "path": "",
            "query": "",
            "subdomain_count": 0,
            "dot_count": 0,
            "hyphen_count": 0,
            "query_parameter_count": 0,
            "is_ip_address": False,
        }

def detect_url_obfuscation(url: str,parsed=None) -> list:
    """Detect common URL obfuscation indicators."""

    indicators = []

    url_lower = url.lower()

    if "%" in url:
        indicators.append("percent_encoding")

    if "@" in url:
        indicators.append("at_symbol")

    if "//" in url[8:]:
        indicators.append("multiple_protocol_separators")

    if "\\" in url:
        indicators.append("backslash")

    if url.count("%") >= 3:
        indicators.append("excessive_percent_encoding")

    return indicators

def detect_lookalike_domain(hostname: str) -> list:
    """Detect domains using lookalike or IDN characters."""

    indicators = []

    if any(
        ord(char) > 127
        for char in hostname
    ):
        indicators.append(
            "domain_contains_non_ascii_characters"
        )

    if any(
        label.lower().startswith("xn--")
        for label in hostname.split(".")
    ):
        indicators.append(
            "domain_uses_idn_or_punycode"
        )

    return indicators

SUSPICIOUS_TLDS = {
    ".xyz",
    ".top",
    ".click",
    ".link",
    ".work",
    ".zip",
    ".mov",
}
URL_SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "is.gd",
    "ow.ly",
    "buff.ly",
    "cutt.ly",
    "shorturl.at",
}
BRAND_DOMAINS = {
    "instagram": {"instagram.com"},
    "facebook": {"facebook.com"},
    "threads": {"threads.net"},
    "google": {"google.com"},
    "microsoft": {"microsoft.com"},
    "apple": {"apple.com"},
    "paypal": {"paypal.com"},
    "amazon": {"amazon.com"},
    "linkedin": {"linkedin.com"},
}

def detect_suspicious_tld(hostname: str) -> list:
    """Detect suspicious top-level domains."""

    hostname_lower = hostname.lower()

    return [
        tld
        for tld in SUSPICIOUS_TLDS
        if hostname_lower.endswith(tld)
    ]

def detect_url_shortener(hostname: str) -> list:
    """Detect known URL-shortening services."""

    hostname_lower = hostname.lower()

    if hostname_lower in URL_SHORTENER_DOMAINS:
        return ["known_url_shortener"]

    return []

def detect_brand_domain_mismatch(
    text: str,
    hostname: str
) -> list:
    """Detect brand mentions pointing to unrelated domains."""

    text_lower = text.lower()
    hostname_lower = hostname.lower()

    indicators = []

    for brand, trusted_domains in BRAND_DOMAINS.items():
        if brand in text_lower:
            if not any(
                hostname_lower == domain
                or hostname_lower.endswith("." + domain)
                for domain in trusted_domains
            ):
                indicators.append(
                    f"brand_domain_mismatch:{brand}"
                )

    return indicators

def analyze_url(url: str) -> dict:
    """
    Analyze a URL for suspicious characteristics.
    """

    risk_score = 0
    indicators = []

    # Parse URL
    parsed = urlparse(url)

    hostname = (
        parsed.hostname.lower()
        if parsed.hostname
        else ""
    )

    # -----------------------------------------------------
    # HTTPS
    # -----------------------------------------------------

    if parsed.scheme.lower() != "https":
        risk_score += 10

        indicators.append(
            "URL does not use HTTPS"
        )

    # -----------------------------------------------------
    # IP address
    # -----------------------------------------------------

    if is_ip_address(hostname):
        risk_score += 25

        indicators.append(
            "URL uses an IP address instead of a domain"
        )

    # -----------------------------------------------------
    # URL shortener
    # -----------------------------------------------------

    if hostname in SHORTENERS:
        risk_score += 20

        indicators.append(
            "URL uses a known URL shortener"
        )

    # -----------------------------------------------------
    # Suspicious TLD
    # -----------------------------------------------------

    for tld in SUSPICIOUS_TLDS:

        if hostname.endswith(tld):

            risk_score += 15

            indicators.append(
                f"Suspicious top-level domain: {tld}"
            )

            break

    # -----------------------------------------------------
    # Suspicious URL keywords
    # -----------------------------------------------------

    url_lower = url.lower()

    found_words = []

    for word in SUSPICIOUS_URL_WORDS:

        if word in url_lower:
            found_words.append(word)

    if found_words:

        risk_score += min(
            len(found_words) * 5,
            20
        )

        indicators.append(
            "Suspicious URL keywords: "
            + ", ".join(sorted(found_words))
        )

    # -----------------------------------------------------
    # Excessive subdomains
    # -----------------------------------------------------

    if (
        not is_ip_address(hostname)
        and hostname.count(".") >= 3
    ):

        risk_score += 10

        indicators.append(
            "URL contains many subdomains"
        )

    # -----------------------------------------------------
    # Brand impersonation / typosquatting
    # -----------------------------------------------------

    for brand, legitimate_domain in PROTECTED_BRANDS.items():

        # Direct brand impersonation
        if (
            brand in hostname
            and hostname != legitimate_domain
        ):

            risk_score += 25

            indicators.append(
                f"Possible {brand} domain impersonation"
            )

            break

        # Typosquatting
        similarity = calculate_domain_similarity(
            hostname,
            legitimate_domain
        )

        if (
            similarity >= 0.75
            and hostname != legitimate_domain
        ):

            risk_score += 30

            indicators.append(
                f"Possible {brand} typosquatting "
                f"(similarity: {similarity})"
            )

            break

    # -----------------------------------------------------
    # Suspicious hostname
    # -----------------------------------------------------

    hostname_indicators = (
        detect_suspicious_hostname(hostname)
    )

    tld_indicators = detect_suspicious_tld(
        hostname
    )

    shortener_indicators = detect_url_shortener(
        hostname
    )

    if shortener_indicators:
        risk_score += 15

        indicators.extend(
            shortener_indicators
        )

    if tld_indicators:
        risk_score += 15

        indicators.extend(
            [
                f"suspicious_tld:{tld}"
                for tld in tld_indicators
            ]
        )

    lookalike_indicators = detect_lookalike_domain(
        hostname
    )

    if lookalike_indicators:
        risk_score += 25

        indicators.extend(
            lookalike_indicators
        )

    if hostname_indicators:

        risk_score += (
            len(hostname_indicators) * 15
        )

        indicators.extend(
            hostname_indicators
        )
        
    
    # -----------------------------------------------------
    # URL obfuscation
    # -----------------------------------------------------

    obfuscation_indicators = (
        detect_url_obfuscation(
            url,
            parsed
        )
    )

    if obfuscation_indicators:

        risk_score += (
            len(obfuscation_indicators) * 10
        )

        indicators.extend(
            obfuscation_indicators
        )

    # -----------------------------------------------------
    # Final score
    # -----------------------------------------------------

    risk_score = min(
        risk_score,
        100
    )

    # -----------------------------------------------------
    # Risk level
    # -----------------------------------------------------

    if risk_score >= 70:
        risk_level = "HIGH"

    elif risk_score >= 30:
        risk_level = "MEDIUM"

    else:
        risk_level = "LOW"

    # -----------------------------------------------------
    # Return result
    # -----------------------------------------------------

    return {
        "url": url,
        "domain": hostname,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "indicators": indicators,
        "features": extract_url_features(url),
        "obfuscation": detect_url_obfuscation(url),
    }