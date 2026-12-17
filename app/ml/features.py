import re
from urllib.parse import urlparse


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

SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "is.gd",
    "cutt.ly",
    "rb.gy",
}

SUSPICIOUS_URL_WORDS = {
    "login",
    "verify",
    "verification",
    "account",
    "secure",
    "security",
    "password",
    "signin",
    "confirm",
    "update",
}

URGENCY_WORDS = {
    "urgent",
    "immediately",
    "right now",
    "act now",
    "last chance",
    "limited time",
    "expires today",
    "don't wait",
}

FEAR_WORDS = {
    "suspended",
    "suspend",
    "deleted",
    "locked",
    "lose access",
    "legal action",
    "police",
    "compromised",
    "at risk",
}

AUTHORITY_WORDS = {
    "security team",
    "support team",
    "official support",
    "administrator",
    "admin team",
    "security department",
    "government",
    "bank security",
    "customer support",
}

CREDENTIAL_WORDS = {
    "password",
    "otp",
    "pin",
    "login details",
    "credentials",
    "verification code",
}

FINANCIAL_WORDS = {
    "send money",
    "send payment",
    "transfer money",
    "pay now",
    "payment",
    "bank account",
    "credit card",
    "debit card",
    "investment",
    "profit",
}

REWARD_WORDS = {
    "you have won",
    "you won",
    "claim your prize",
    "free giveaway",
    "free gift",
    "free iphone",
    "free phone",
    "winner",
    "giveaway",
}

CTA_WORDS = {
    "click here",
    "click the link",
    "verify now",
    "verify your account",
    "confirm now",
    "login now",
    "open this link",
    "visit this link",
    "claim now",
}


def extract_urls(text: str) -> list:
    """
    Extract HTTP and HTTPS URLs.
    """

    return re.findall(
        r"https?://[^\s]+",
        str(text),
    )


def contains_any(text: str, patterns: set) -> int:
    """
    Return 1 if any supplied pattern exists in the text.
    Otherwise return 0.
    """

    text_lower = text.lower()

    for pattern in patterns:
        if pattern in text_lower:
            return 1

    return 0


def count_patterns(text: str, patterns: set) -> int:
    """
    Count how many supplied patterns occur in the text.
    """

    text_lower = text.lower()

    count = 0

    for pattern in patterns:
        if pattern in text_lower:
            count += 1

    return count


def analyze_url_features(url: str) -> dict:
    """
    Extract security-related numerical features from a URL.
    """

    try:
        parsed = urlparse(url)

        hostname = parsed.hostname or ""
        hostname = hostname.lower()

    except Exception:
        hostname = ""
        parsed = None

    is_https = int(
        url.lower().startswith("https://")
    )

    is_ip = int(
        bool(
            re.match(
                r"^(?:\d{1,3}\.){3}\d{1,3}$",
                hostname,
            )
        )
    )

    is_shortener = int(
        hostname in SHORTENERS
    )

    suspicious_tld = int(
        any(
            hostname.endswith(tld)
            for tld in SUSPICIOUS_TLDS
        )
    )

    suspicious_word_count = count_patterns(
        hostname,
        SUSPICIOUS_URL_WORDS,
    )

    excessive_subdomains = int(
        not is_ip
        and hostname.count(".") >= 3
    )

    has_punycode = int(
        "xn--" in hostname
    )

    has_at_symbol = int(
        "@" in url
    )

    has_percent_encoding = int(
        "%" in url
    )

    has_non_standard_port = 0

    if parsed is not None:

        try:
            port = parsed.port

            if port is not None and port not in {
                80,
                443,
            }:
                has_non_standard_port = 1

        except ValueError:
            has_non_standard_port = 1

    return {
        "url_present": 1,
        "url_count": 1,
        "https": is_https,
        "ip_address_url": is_ip,
        "shortener": is_shortener,
        "suspicious_tld": suspicious_tld,
        "suspicious_url_word_count": suspicious_word_count,
        "excessive_subdomains": excessive_subdomains,
        "punycode": has_punycode,
        "at_symbol": has_at_symbol,
        "percent_encoding": has_percent_encoding,
        "non_standard_port": has_non_standard_port,
    }


def extract_security_features(text: str) -> dict:
    """
    Extract security-aware numerical features from a post.
    """

    text = str(text)

    urls = extract_urls(text)

    features = {
        "url_present": 0,
        "url_count": len(urls),

        "https": 0,
        "ip_address_url": 0,
        "shortener": 0,
        "suspicious_tld": 0,
        "suspicious_url_word_count": 0,
        "excessive_subdomains": 0,
        "punycode": 0,
        "at_symbol": 0,
        "percent_encoding": 0,
        "non_standard_port": 0,

        "urgency": contains_any(
            text,
            URGENCY_WORDS,
        ),

        "urgency_count": count_patterns(
            text,
            URGENCY_WORDS,
        ),

        "fear": contains_any(
            text,
            FEAR_WORDS,
        ),

        "fear_count": count_patterns(
            text,
            FEAR_WORDS,
        ),

        "authority": contains_any(
            text,
            AUTHORITY_WORDS,
        ),

        "authority_count": count_patterns(
            text,
            AUTHORITY_WORDS,
        ),

        "credential_request": contains_any(
            text,
            CREDENTIAL_WORDS,
        ),

        "credential_count": count_patterns(
            text,
            CREDENTIAL_WORDS,
        ),

        "financial_request": contains_any(
            text,
            FINANCIAL_WORDS,
        ),

        "financial_count": count_patterns(
            text,
            FINANCIAL_WORDS,
        ),

        "reward": contains_any(
            text,
            REWARD_WORDS,
        ),

        "reward_count": count_patterns(
            text,
            REWARD_WORDS,
        ),

        "call_to_action": contains_any(
            text,
            CTA_WORDS,
        ),

        "call_to_action_count": count_patterns(
            text,
            CTA_WORDS,
        ),
    }

    if urls:

        features["url_present"] = 1

        url_features = [
            analyze_url_features(url)
            for url in urls
        ]

        features["https"] = max(
            item["https"]
            for item in url_features
        )

        features["ip_address_url"] = max(
            item["ip_address_url"]
            for item in url_features
        )

        features["shortener"] = max(
            item["shortener"]
            for item in url_features
        )

        features["suspicious_tld"] = max(
            item["suspicious_tld"]
            for item in url_features
        )

        features["suspicious_url_word_count"] = max(
            item["suspicious_url_word_count"]
            for item in url_features
        )

        features["excessive_subdomains"] = max(
            item["excessive_subdomains"]
            for item in url_features
        )

        features["punycode"] = max(
            item["punycode"]
            for item in url_features
        )

        features["at_symbol"] = max(
            item["at_symbol"]
            for item in url_features
        )

        features["percent_encoding"] = max(
            item["percent_encoding"]
            for item in url_features
        )

        features["non_standard_port"] = max(
            item["non_standard_port"]
            for item in url_features
        )

    return features