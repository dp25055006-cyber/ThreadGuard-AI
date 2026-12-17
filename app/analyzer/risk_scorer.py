ML_LABEL_RISK = {
    "SAFE": 0,
    "PHISHING": 80,
    "SCAM": 75,
    "SOCIAL_ENGINEERING": 70,
    "IMPERSONATION": 75,
    "MALICIOUS_URL": 90,
    "GIVEAWAY_SCAM": 65,
    "INVESTMENT_SCAM": 75,
}


def get_ml_risk_score(ml_result):
    """Convert ML prediction and confidence into a risk score."""

    prediction = ml_result.get(
        "prediction",
        "SAFE"
    )

    confidence = float(
        ml_result.get(
            "confidence",
            0
        )
    )

    base_score = ML_LABEL_RISK.get(
        prediction,
        0
    )

    adjusted_score = (
        base_score * confidence
    )

    return round(
        adjusted_score
    )


def calculate_detection_confidence(
    text_score,
    url_score,
    social_engineering_score
):
    """Calculate confidence based on independent signals."""

    signals = 0

    if text_score >= 30:
        signals += 1

    if url_score >= 30:
        signals += 1

    if social_engineering_score >= 30:
        signals += 1

    if signals >= 3:
        return "HIGH"

    if signals >= 2:
        return "MEDIUM"

    return "LOW"


def detect_multi_signal_correlation(
    text_score,
    url_score,
    social_engineering_score
):
    """
    Detect strength of correlation between independent
    detection signals.
    """

    signals = 0

    if text_score >= 30:
        signals += 1

    if url_score >= 30:
        signals += 1

    if social_engineering_score >= 30:
        signals += 1

    if signals >= 3:
        correlation_level = "STRONG"

    elif signals >= 2:
        correlation_level = "MODERATE"

    else:
        correlation_level = "WEAK"

    return {
        "correlation_level": correlation_level,
        "signal_count": signals,
        "text_signal": text_score >= 30,
        "url_signal": url_score >= 30,
        "social_engineering_signal": (
            social_engineering_score >= 30
        ),
    }


def apply_false_positive_reduction(
    score,
    text_result=None,
    social_result=None,
    informational=False,
    trusted_url=False
):
    """
    Reduce false-positive risk while preserving the
    original function interface.
    """

    # Support the original keyword-based interface.
    if informational:
        score = max(
            score - 15,
            0
        )

    if trusted_url:
        score = max(
            score - 5,
            0
        )

    # Support the newer result-based interface.
    if text_result is not None:
        informational_patterns = (
            text_result.get(
                "informational_patterns",
                []
            )
        )

        if informational_patterns:
            score = max(
                score - 10,
                0
            )

    if social_result is not None:
        social_informational = (
            social_result.get(
                "informational_patterns",
                []
            )
        )

        if social_informational:
            score = max(
                score - 10,
                0
            )

    return score


def apply_context_adjustment(
    score,
    text_result=None,
    social_result=None
):
    """Apply additional context-aware score adjustments."""

    if text_result is None:
        text_result = {}

    if social_result is None:
        social_result = {}

    informational_patterns = (
        text_result.get(
            "informational_patterns",
            []
        )
    )

    social_informational = (
        social_result.get(
            "informational_patterns",
            []
        )
    )

    if (
        informational_patterns
        and social_informational
    ):
        score = max(
            score - 5,
            0
        )

    return score


def classify_attack_type(
    text_result,
    url_results,
    social_result
):
    """Classify the detected attack types."""

    attack_types = []

    phishing_patterns = text_result.get(
        "phishing_patterns",
        []
    )

    scam_patterns = text_result.get(
        "scam_campaign_patterns",
        []
    )

    if (
        "otp_request" in phishing_patterns
        or "credential_request" in phishing_patterns
        or "account_verification" in phishing_patterns
        or "account_threat" in phishing_patterns
    ):
        attack_types.append("Phishing")

    if "credential_request" in phishing_patterns:
        attack_types.append("Credential Theft")

    if (
        scam_patterns
        or social_result.get(
            "investment_scam_patterns"
        )
        or social_result.get(
            "crypto_scam_patterns"
        )
        or social_result.get(
            "reward_patterns"
        )
    ):
        attack_types.append("Scam")

    if social_result.get(
        "investment_scam_patterns"
    ):
        attack_types.append("Investment Scam")

    if social_result.get(
        "crypto_scam_patterns"
    ):
        attack_types.append("Giveaway Scam")

    has_impersonation = bool(
        social_result.get(
            "authority_impersonation"
        )
    )

    for url_result in url_results:
        indicators = url_result.get(
            "indicators",
            []
        )

        if any(
            "brand_domain_mismatch:" in indicator
            for indicator in indicators
        ):
            has_impersonation = True
            break

    if has_impersonation:
        attack_types.append("Impersonation")

    has_malicious_url = False

    for url_result in url_results:
        url_risk_level = url_result.get(
            "risk_level"
        )

        url_risk_score = url_result.get(
            "risk_score",
            0
        )

        if (
            url_risk_level in ["MEDIUM", "HIGH"]
            or url_risk_score >= 70
        ):
            has_malicious_url = True
            break

    if has_malicious_url:
        attack_types.append(
            "Malicious URL"
        )

    if (
        social_result.get(
            "risk_score",
            0
        ) >= 30
        and "Social Engineering" not in attack_types
    ):
        attack_types.append(
            "Social Engineering"
        )

    if not attack_types:
        return "Unknown"

    return ", ".join(
        dict.fromkeys(attack_types)
    )

def classify_threat_severity(
    score,
    indicators=None
):
    """Classify threat severity using score and indicators."""

    if indicators is None:
        indicators = []

    # Critical severity for very high scores
    # combined with high-impact indicators.
    critical_indicators = [
        "Credential Theft",
        "Account Takeover",
        "Malicious URL",
        "Ransomware",
        "Data Exfiltration",
    ]

    if (
        score >= 80
        and any(
            indicator in critical_indicators
            for indicator in indicators
        )
    ):
        return "CRITICAL"

    if score >= 70:
        return "HIGH"

    if score >= 30:
        return "MEDIUM"

    return "LOW"

def calculate_risk_score(
    text_score,
    url_score,
    social_engineering_score,
    url_results=None,
    social_result=None
):
    """Calculate rule-based risk score."""

    if url_results is None:
        url_results = []

    if social_result is None:
        social_result = {}

    TEXT_WEIGHT = 0.25
    URL_WEIGHT = 0.35
    SOCIAL_ENGINEERING_WEIGHT = 0.40

    text_contribution = (
        text_score * TEXT_WEIGHT
    )

    url_contribution = (
        url_score * URL_WEIGHT
    )

    social_engineering_contribution = (
        social_engineering_score
        * SOCIAL_ENGINEERING_WEIGHT
    )

    weighted_score = (
        text_contribution
        + url_contribution
        + social_engineering_contribution
    )

    correlation_bonus = 0
    correlation_reasons = []

    urgency = social_result.get(
        "urgency",
        []
    )

    fear = social_result.get(
        "fear_or_threat",
        []
    )

    authority = social_result.get(
        "authority_impersonation",
        []
    )

    credentials = social_result.get(
        "credential_requests",
        []
    )

    financial = social_result.get(
        "financial_requests",
        []
    )

    rewards = social_result.get(
        "reward_patterns",
        []
    )

    call_to_action = social_result.get(
        "call_to_action",
        []
    )

    verification_requests = social_result.get(
        "verification_requests",
        []
    )

    investment_patterns = social_result.get(
        "investment_scam_patterns",
        []
    )

    crypto_patterns = social_result.get(
        "crypto_scam_patterns",
        []
    )

    payment_patterns = social_result.get(
        "payment_risk_patterns",
        []
    )

    # --------------------------------------------------
    # Account / verification context
    # --------------------------------------------------

    has_account_threat = any(
        (
            "account" in item.lower()
            or "access" in item.lower()
        )
        for item in fear
    )

    cta_text = " ".join(
        call_to_action
    ).lower()

    verification_text = " ".join(
        verification_requests
    ).lower()

    has_account_verification = (
        len(verification_requests) > 0
        or any(
            term in cta_text
            for term in [
                "verify your account",
                "verify your identity",
                "security verification",
                "security check",
                "complete security",
                "confirm your identity",
            ]
        )
        or any(
            term in verification_text
            for term in [
                "verify",
                "security verification",
                "security check",
            ]
        )
    )

    # --------------------------------------------------
    # Suspicious URL
    # --------------------------------------------------

    suspicious_url = any(
        result.get(
            "risk_level"
        ) in ["MEDIUM", "HIGH"]
        for result in url_results
    )

    # --------------------------------------------------
    # Correlation Rule 1
    # Brand authority + CTA
    # --------------------------------------------------

    if (
        authority
        and call_to_action
    ):
        correlation_bonus += 20

        correlation_reasons.append(
            "Authority impersonation combined with a call to action."
        )

    # --------------------------------------------------
    # Correlation Rule 2
    # Suspicious URL + credentials
    # --------------------------------------------------

    if (
        suspicious_url
        and credentials
    ):
        correlation_bonus += 25

        correlation_reasons.append(
            "Suspicious URL combined with credential requests."
        )

    # --------------------------------------------------
    # Correlation Rule 3
    # Urgency + fear + CTA
    # --------------------------------------------------

    if (
        urgency
        and fear
        and call_to_action
    ):
        correlation_bonus += 15

        correlation_reasons.append(
            "Urgency, fear, and call-to-action signals are correlated."
        )

    # --------------------------------------------------
    # Correlation Rule 4
    # Authority + credentials
    # --------------------------------------------------

    if (
        authority
        and credentials
    ):
        correlation_bonus += 20

        correlation_reasons.append(
            "Authority impersonation combined with credential collection."
        )

    # --------------------------------------------------
    # Correlation Rule 5
    # Account threat + verification + credentials
    # --------------------------------------------------

    if (
        has_account_threat
        and has_account_verification
        and credentials
    ):
        correlation_bonus += 25

        correlation_reasons.append(
            "Account threat combined with account "
            "verification and a credential request."
        )

    # --------------------------------------------------
    # Correlation Rule 6
    # Suspicious URL + social engineering
    # --------------------------------------------------

    if (
        suspicious_url
        and social_engineering_score >= 30
    ):
        correlation_bonus += 20

        correlation_reasons.append(
            "A suspicious URL is combined with "
            "social-engineering pressure or a call-to-action."
        )

    # --------------------------------------------------
    # Correlation Rule 7
    # Reward + financial request
    # --------------------------------------------------

    if (
        rewards
        and financial
    ):
        correlation_bonus += 25

        correlation_reasons.append(
            "A reward or prize claim is combined with a "
            "financial request."
        )

    # --------------------------------------------------
    # Correlation Rule 8
    # Account threat + verification + pressure
    # --------------------------------------------------

    if (
        has_account_threat
        and has_account_verification
        and (
            urgency
            or call_to_action
        )
        and not credentials
    ):
        correlation_bonus += 20

        correlation_reasons.append(
            "Account threat combined with forced security verification."
        )

    # --------------------------------------------------
    # Correlation Rule 9
    # Investment scam
    # --------------------------------------------------

    if (
        len(investment_patterns) >= 2
        and (
            financial
            or urgency
        )
    ):
        correlation_bonus += 25

        correlation_reasons.append(
            "Investment scam promises combined with "
            "financial or urgency signals."
        )

    # --------------------------------------------------
    # Correlation Rule 10
    # Crypto reward + wallet/financial
    # --------------------------------------------------

    if (
        crypto_patterns
        and (
            rewards
            or financial
        )
    ):
        correlation_bonus += 25

        correlation_reasons.append(
            "Crypto reward language combined with "
            "wallet or financial signals."
        )

    # --------------------------------------------------
    # Correlation Rule 11
    # Payment problem + account threat + action
    # --------------------------------------------------

    if (
        payment_patterns
        and has_account_threat
        and (
            urgency
            or call_to_action
        )
    ):
        correlation_bonus += 20

        correlation_reasons.append(
            "Payment problem combined with account threat "
            "and forced action."
        )

    # Maximum correlation contribution.
    correlation_bonus = min(
        correlation_bonus,
        60
    )

    # --------------------------------------------------
    # Initial rule score
    # --------------------------------------------------

    rule_score = (
        weighted_score
        + correlation_bonus
    )

    # --------------------------------------------------
    # False-positive/context adjustments
    # --------------------------------------------------

    rule_score = apply_false_positive_reduction(
        rule_score,
        text_result=None,
        social_result=social_result
    )

    rule_score = apply_context_adjustment(
        rule_score,
        text_result=None,
        social_result=social_result
    )

    rule_score = round(
        max(
            0,
            min(
                rule_score,
                100
            )
        )
    )

    risk_level = classify_threat_severity(
        rule_score
    )

    attack_type = classify_attack_type(
        {
            "phishing_patterns": []
        },
        url_results,
        social_result
    )

    # --------------------------------------------------
    # Compatibility breakdown
    # --------------------------------------------------

    breakdown = {
        "text": {
            "score": text_score,
            "weight": TEXT_WEIGHT,
            "contribution": round(
                text_contribution,
                2
            ),
        },

        "url": {
            "score": url_score,
            "weight": URL_WEIGHT,
            "contribution": round(
                url_contribution,
                2
            ),
        },

        "social_engineering": {
            "score": social_engineering_score,
            "weight": SOCIAL_ENGINEERING_WEIGHT,
            "contribution": round(
                social_engineering_contribution,
                2
            ),
        },

        "weighted": {
            "score": round(
                weighted_score,
                2
            ),
        },

        "correlation": {
            "bonus": correlation_bonus,
            "reasons": correlation_reasons,
        },

        "final": {
            "score": rule_score,
            "risk_level": risk_level,
        },
    }

    return {
        "risk_score": rule_score,
        "risk_level": risk_level,
        "attack_type": attack_type,

        "weighted_score": round(
            weighted_score,
            2
        ),

        "correlation_bonus": correlation_bonus,

        "correlation_reasons": correlation_reasons,

        "detection_confidence": calculate_detection_confidence(
            text_score,
            url_score,
            social_engineering_score
        ),

        "multi_signal_correlation": (
            detect_multi_signal_correlation(
                text_score,
                url_score,
                social_engineering_score
            )
        ),

        "breakdown": breakdown,
    }