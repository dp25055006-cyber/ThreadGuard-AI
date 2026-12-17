import re


URGENCY_PATTERNS = [
    "urgent",
    "act now",
    "act immediately",
    "immediately",
    "right now",
    "do it now",
    "last chance",
    "limited time",
    "expires today",
    "expires soon",
    "don't wait",
    "dont wait",
    "time is running out",
    "respond immediately",
    "respond now",
    "take action now",
    "take action immediately",
    "immediate action",
    "without delay",
    "final warning",
    "final notice",
    "within 24 hours",
    "within 1 hour",
    "payment now",
    "send your payment now",    
    "within 48 hours",
    "act immediately",
    
]


FEAR_PATTERNS = [
    "account will be deleted",
    "account will be suspended",
    "account has been suspended",
    "account will be locked",
    "account has been locked",
    "account will be disabled",
    "account has been disabled",
    "account will be permanently disabled",
    "your account is at risk",
    "you will lose access",
    "you will permanently lose access",
    "lose access to your account",
    "legal action",
    "police will",
    "law enforcement",
    "your account has been compromised",
    "your account was compromised",
    "security breach",
    "unauthorized access",
    "suspicious activity",
    "unusual activity",
    "failure to verify",
    "access will be revoked",
    "prevent your account from being locked",
    "prevent your account from being suspended",
    "prevent your account from being disabled",
    "account access will be restricted",
    "it will be locked",
    "will be locked",
    "will be suspended",
    "will be disabled",
    "permanently lose access",
]


AUTHORITY_PATTERNS = [
    "security team",
    "support team",
    "official support",
    "administrator",
    "admin team",
    "security department",
    "government",
    "bank security",
    "customer support",

    "instagram security",
    "instagram support",
    "instagram official",
    "meta security",
    "meta support",
    "meta official",
    "threads security",
    "threads support",
    "threads official",
    "facebook security",
    "facebook support",
    "facebook official",
    "google security",
    "google support",
    "microsoft security",
    "microsoft support",
    "apple security",
    "apple support",
    "paypal security",
    "paypal support",
    "amazon security",
    "amazon support",
    "linkedin security",
    "linkedin support",
]


CREDENTIAL_PATTERNS = [
    "enter your password",
    "send your password",
    "enter password",
    "share your password",
    "provide your password",
    "submit your password",
    "enter your otp",
    "send your otp",
    "share otp",
    "provide otp",
    "provide your otp",
    "enter your pin",
    "send your pin",
    "share your pin",
    "provide your pin",
    "enter your username",
    "send your username",
    "share your username",
    "provide your username",
    "enter your credentials",
    "send your credentials",
    "share your credentials",
    "provide your credentials",
    "enter your verification code",
    "send your verification code",
    "provide your verification code",
    "share your verification code",
    "give me your password",
    "give us your password",
    "login now",
    "log in now",
    "enter your login details",
    "provide your login details",
    "share your login details",
]


FINANCIAL_PATTERNS = [
    "send money",
    "send payment",
    "transfer money",
    "transfer funds",
    "pay now",
    "make a payment",
    "send ₹",
    "send rs",
    "send inr",
    "bank account",
    "bank details",
    "credit card",
    "debit card",
    "card details",
    "payment details",
    "payment information",
    "account number",
    "routing number",
    "upi",
    "upi id",
    "wallet address",
    "crypto wallet",
    "wallet information",
    "deposit now",
    "pay a fee",
    "processing fee",
    "withdrawal fee",
    "investment opportunity",
    "guaranteed profit",
    "guaranteed returns",
    "double your money",
    "double your investment",
    "secure your investment",
    "investment position",
]


REWARD_PATTERNS = [
    "you have won",
    "you won",
    "claim your prize",
    "claim prize",
    "free giveaway",
    "you are selected",
    "you've been selected",
    "you have been selected",
    "congratulations",
    "free gift",
    "free iphone",
    "free money",
    "exclusive reward",
    "claim your reward",
    "claim your free crypto",
    "you have been chosen",
    "winner",
    "lucky winner",
    "cash prize",
    "instant reward",
    "guaranteed prize",
    "crypto reward",
    "free crypto",
    "crypto giveaway",
]


CALL_TO_ACTION_PATTERNS = [
    "click here",
    "click the link",
    "click this link",
    "click below",
    "verify now",
    "verify your account",
    "verify your identity",
    "confirm now",
    "confirm your account",
    "confirm your identity",
    "login now",
    "log in now",
    "open this link",
    "visit this link",
    "tap here",
    "tap the link",
    "follow this link",
    "use this link",
    "complete verification",
    "complete the verification",
    "complete security verification",
    "complete the security verification",
    "complete security check",
    "complete the security check",
    "update your account",
    "update your payment information",
    "secure your account",
    "restore your account",
    "unlock your account",
    "send your wallet information",
    "send your payment",
    "claim your free crypto",
    "send your payment now",
    "secure your investment",
    "claim your investment",
]


VERIFICATION_PATTERNS = [
    "security verification",
    "security verification required",
    "security verification is required",
    "security check",
    "complete security check",
    "complete the security check",
    "verify your account",
    "verify your identity",
    "confirm your identity",
    "account requires security verification",
    "account requires immediate security verification",
]


INVESTMENT_SCAM_PATTERNS = [
    "guaranteed profit",
    "guaranteed returns",
    "double your money",
    "double your investment",
    "make money fast",
    "investment opportunity",
    "risk-free investment",
    "instant profit",
]


CRYPTO_SCAM_PATTERNS = [
    "crypto giveaway",
    "free crypto",
    "crypto reward",
    "claim your free crypto",
    "free crypto reward",
    "wallet information",
    "send your wallet information",
    "wallet address",
]


PAYMENT_RISK_PATTERNS = [
    "payment failed",
    "update your payment",
    "update your payment information",
    "payment information",
    "payment details",
    "verify your payment",
    "confirm your payment",
]


INFORMATIONAL_PATTERNS = [
    "published a guide",
    "published a report",
    "published research",
    "security researchers",
    "researchers found",
    "security awareness",
    "cybersecurity awareness",
    "security training",
    "cybersecurity training",
    "educational",
    "for educational purposes",
    "learn how",
    "learning about",
    "study how",
    "studied how",
    "explaining how",
    "explains how",
    "teaches users",
    "training teaches",
    "recommends",
    "recommend",
]


INFORMATIONAL_IMPERSONATION_PATTERNS = [
    "learning about impersonation",
    "learn about impersonation",
    "studying impersonation",
    "study impersonation",
    "impersonation awareness",
    "security awareness",
    "cybersecurity awareness",
    "security training",
    "cybersecurity training",
    "educational",
    "for educational purposes",
    "learn how attackers impersonate",
    "learn how attackers pretend",
    "study how attackers impersonate",
    "study how attackers pretend",
    "explaining how attackers impersonate",
    "explaining how attackers pretend",
    "explains how attackers impersonate",
    "explains how attackers pretend",
]


def detect_patterns(text: str, patterns: list) -> list:
    """Return patterns found in the supplied text."""

    text_lower = text.lower()
    detected = []

    for pattern in patterns:
        if pattern in text_lower:
            detected.append(pattern)

    return detected


def analyze_social_engineering(text: str) -> dict:
    """Analyze text for social engineering indicators."""

    urgency = detect_patterns(
        text,
        URGENCY_PATTERNS
    )

    fear = detect_patterns(
        text,
        FEAR_PATTERNS
    )

    authority = detect_patterns(
        text,
        AUTHORITY_PATTERNS
    )

    credentials = detect_patterns(
        text,
        CREDENTIAL_PATTERNS
    )

    financial = detect_patterns(
        text,
        FINANCIAL_PATTERNS
    )

    rewards = detect_patterns(
        text,
        REWARD_PATTERNS
    )

    call_to_action = detect_patterns(
        text,
        CALL_TO_ACTION_PATTERNS
    )

    verification_requests = detect_patterns(
        text,
        VERIFICATION_PATTERNS
    )

    investment_scam_patterns = detect_patterns(
        text,
        INVESTMENT_SCAM_PATTERNS
    )

    crypto_scam_patterns = detect_patterns(
        text,
        CRYPTO_SCAM_PATTERNS
    )

    payment_risk_patterns = detect_patterns(
        text,
        PAYMENT_RISK_PATTERNS
    )

    informational = detect_patterns(
        text,
        INFORMATIONAL_PATTERNS
    )

    informational_impersonation_matches = detect_patterns(
        text,
        INFORMATIONAL_IMPERSONATION_PATTERNS
    )

    is_informational = len(informational) > 0

    is_informational_impersonation = (
        len(informational_impersonation_matches) > 0
    )

    risk_score = 0

    risk_score += len(urgency) * 10
    risk_score += len(fear) * 15
    risk_score += len(authority) * 10
    risk_score += len(credentials) * 20
    risk_score += len(financial) * 15
    risk_score += len(rewards) * 10
    risk_score += len(call_to_action) * 5

    # Investment scams become stronger when multiple
    # investment promises appear together.
    if len(investment_scam_patterns) >= 2:
        risk_score += 20

    elif (
        len(investment_scam_patterns) == 1
        and (
            len(financial) > 0
            or len(urgency) > 0
        )
    ):
        risk_score += 15

    # Crypto scams become stronger when reward language
    # is combined with crypto or wallet language.
    if (
        len(crypto_scam_patterns) > 0
        and (
            len(rewards) > 0
            or len(financial) > 0
        )
    ):
        risk_score += 20

    # Payment fraud becomes stronger when payment failure
    # is combined with an action request.
    if (
        len(payment_risk_patterns) >= 2
        and (
            len(urgency) > 0
            or len(call_to_action) > 0
        )
    ):
        risk_score += 20

    if is_informational:
        risk_score = max(
            risk_score - 10,
            0
        )

    if is_informational_impersonation:
        risk_score = max(
            risk_score - 20,
            0
        )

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
        "risk_score": risk_score,
        "risk_level": risk_level,
        "urgency": urgency,
        "fear_or_threat": fear,
        "authority_impersonation": authority,
        "credential_requests": credentials,
        "financial_requests": financial,
        "reward_patterns": rewards,
        "call_to_action": call_to_action,
        "verification_requests": verification_requests,
        "investment_scam_patterns": investment_scam_patterns,
        "crypto_scam_patterns": crypto_scam_patterns,
        "payment_risk_patterns": payment_risk_patterns,
        "informational_patterns": informational,
        "informational_impersonation_patterns": (
            informational_impersonation_matches
        ),
    }