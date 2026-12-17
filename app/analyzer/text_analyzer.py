import re


SUSPICIOUS_KEYWORDS = [
    "verify your account",
    "verify account",
    "confirm your account",
    "account suspended",
    "account will be deleted",
    "click here",
    "urgent",
    "act now",
    "limited time",
    "claim your prize",
    "you have won",
    "free giveaway",
    "send your password",
    "enter your password",
    "login now",
]


ADVANCED_PHISHING_CONTEXT = [
    "verify your account",
    "confirm your identity",
    "verify your identity",
    "account will be suspended",
    "account will be locked",
    "account will be disabled",
    "account requires security verification",
    "account requires immediate security verification",
    "security verification required",
    "security verification is required",
    "complete security verification",
    "complete the security verification",
    "complete security check",
    "complete the security check",
    "unusual login activity",
    "unusual activity",
    "suspicious login detected",
    "security alert",
    "security warning",
    "click the link to verify",
    "login to restore access",
    "enter your password",
    "confirm your password",
    "enter your username",
    "update your payment",
    "update your payment information",
    "payment failed",
    "prevent your account from being locked",
    "prevent your account from being suspended",
    "prevent your account from being disabled",
    "permanently lose access",
]


SCAM_CAMPAIGN_PATTERNS = [
    "claim your reward",
    "claim your bonus",
    "claim your free crypto",
    "free crypto reward",
    "crypto reward",
    "you have been selected",
    "you are the lucky winner",
    "lucky winner",
    "exclusive offer",
    "limited offer",
    "guaranteed profit",
    "guaranteed returns",
    "double your money",
    "double your investment",
    "make money fast",
    "investment opportunity",
    "risk-free investment",
    "instant profit",
    "crypto giveaway",
    "airdrop",
    "free crypto",
    "wallet information",
]


PHISHING_PATTERNS = {
    "account_verification": [
        r"\bverify\s+(your|the)\s+(account|identity|profile)\b",
        r"\bconfirm\s+(your|the)\s+(account|identity|profile)\b",
        r"\bvalidate\s+(your|the)\s+(account|identity|profile)\b",
        r"\bverify\s+(your|the)\s+identity\b",
        r"\bconfirm\s+(your|the)\s+identity\b",
        r"\baccount\s+(requires|needs)\s+(immediate\s+)?(security\s+)?(verification|confirmation)\b",
        r"\bsecurity\s+verification\s+(is\s+)?required\b",
        r"\bcomplete\s+(the\s+)?security\s+(check|verification)\b",
    ],
    "credential_request": [
        r"\benter\s+(your|the)\s+(password|login|username)\b",
        r"\bprovide\s+(your|the)\s+(password|login|credentials)\b",
        r"\bsubmit\s+(your|the)\s+(password|credentials)\b",
        r"\bshare\s+(your|the)\s+(password|credentials|username)\b",
        r"\bconfirm\s+(your|the)\s+(password|credentials)\b",
        r"\b(enter|provide|submit|share)\s+(your|the)\s+(login\s+details|login\s+information|account\s+credentials)\b",
        r"\blog\s*in\s+to\s+(verify|confirm|secure)\b",
    ],
    "security_alert": [
        r"\bsuspicious\s+(login|activity|sign[- ]?in)\b",
        r"\bsecurity\s+(alert|warning|notice)\b",
        r"\bunauthorized\s+(login|activity|access)\b",
        r"\bunusual\s+(login|activity|sign[- ]?in)\b",
    ],
    "account_threat": [
        r"\baccount\s+(will\s+be|has\s+been)\s+(suspended|locked|disabled)\b",
        r"\baccount\s+suspension\b",
        r"\baccount\s+will\s+be\s+closed\b",
        r"\bprevent\s+(your\s+)?account\s+from\s+being\s+(locked|suspended|disabled)\b",
        r"\baccount\s+will\s+be\s+permanently\s+(disabled|locked|suspended)\b",
        r"\byou\s+will\s+permanently\s+lose\s+access\b",
        r"\byou\s+will\s+lose\s+access\s+to\s+(your\s+)?account\b",
    ],
    "payment_verification": [
        r"\bverify\s+(your\s+)?(payment|billing|card|bank)\b",
        r"\bconfirm\s+(your\s+)?(payment|billing|card|bank)\b",
        r"\bupdate\s+(your\s+)?(payment|billing|card)\s+(information|details)\b",
        r"\bpayment\s+(information|details)\s+(is\s+)?required\b",
        r"\bpayment\s+failed\b",
    ],
    "otp_request": [
        r"\b(send|share|provide|enter)\s+(your\s+)?(otp|one[- ]time\s+password|verification\s+code)\b",
        r"\bverification\s+code\b",
        r"\bone[- ]time\s+password\b",
    ],
}


INFORMATIONAL_PATTERNS = [
    "learning about phishing",
    "learn about phishing",
    "studying phishing",
    "study phishing",
    "phishing awareness",
    "security awareness",
    "cybersecurity awareness",
    "security training",
    "cybersecurity training",
    "educational",
    "for educational purposes",
    "learn how attackers",
    "learn how phishing",
    "study how attackers",
    "study how phishing",
    "explaining how attackers",
    "explaining how phishing",
    "explains how attackers",
    "explains how phishing",
    "security researchers",
    "researchers found",
    "published research",
    "published a report",
    "published a guide",
]


def extract_urls(text: str) -> list:
    """Extract HTTP/HTTPS URLs from text."""

    return re.findall(
        r"https?://[^\s]+",
        text
    )


def detect_advanced_phishing_context(text: str) -> list:
    """Detect contextual phishing phrases."""

    text_lower = text.lower()

    return [
        pattern
        for pattern in ADVANCED_PHISHING_CONTEXT
        if pattern in text_lower
    ]


def detect_scam_campaign_patterns(text: str) -> list:
    """Detect common scam campaign language."""

    text_lower = text.lower()

    return [
        pattern
        for pattern in SCAM_CAMPAIGN_PATTERNS
        if pattern in text_lower
    ]


def analyze_text(text: str) -> dict:
    """Analyze text for security and phishing indicators."""

    phishing_matches = []

    for category, patterns in PHISHING_PATTERNS.items():
        for pattern in patterns:
            if re.search(pattern, text, re.IGNORECASE):
                phishing_matches.append(category)
                break

    phishing_score = 0

    if "account_verification" in phishing_matches:
        phishing_score += 20

    if "credential_request" in phishing_matches:
        phishing_score += 30

    if "security_alert" in phishing_matches:
        phishing_score += 15

    if "account_threat" in phishing_matches:
        phishing_score += 25

    if "payment_verification" in phishing_matches:
        phishing_score += 25

    if "otp_request" in phishing_matches:
        phishing_score += 30

    advanced_phishing_context = (
        detect_advanced_phishing_context(text)
    )

    if advanced_phishing_context:
        phishing_score += min(
            len(advanced_phishing_context) * 5,
            20
        )

    scam_campaign_patterns = (
        detect_scam_campaign_patterns(text)
    )

    if scam_campaign_patterns:
        phishing_score += min(
            len(scam_campaign_patterns) * 5,
            20
        )

    text_lower = text.lower()

    informational_matches = []

    for phrase in INFORMATIONAL_PATTERNS:
        if phrase in text_lower:
            informational_matches.append(phrase)

    is_informational = len(informational_matches) > 0

    detected_keywords = []

    for keyword in SUSPICIOUS_KEYWORDS:
        if keyword in text_lower:
            detected_keywords.append(keyword)

    urls = extract_urls(text)

    risk_score = 0

    # Each suspicious keyword contributes 10 points.
    risk_score += len(detected_keywords) * 10

    # Additional contextual combinations.
    if (
        "credential_request" in phishing_matches
        and "account_threat" in phishing_matches
    ):
        phishing_score += 10

    if (
        "account_verification" in phishing_matches
        and "account_threat" in phishing_matches
    ):
        phishing_score += 10

    if (
        "payment_verification" in phishing_matches
        and "account_threat" in phishing_matches
    ):
        phishing_score += 10

    # Strong scam combinations.
    if len(scam_campaign_patterns) >= 2:
        phishing_score += 10

    if is_informational:
        phishing_score = max(
            phishing_score - 20,
            0
        )

    risk_score += phishing_score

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
        "text": text,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "detected_keywords": detected_keywords,
        "detected_urls": urls,
        "phishing_patterns": phishing_matches,
        "phishing_score": phishing_score,
        "informational_patterns": informational_matches,
        "advanced_phishing_context": advanced_phishing_context,
        "scam_campaign_patterns": scam_campaign_patterns,
    }