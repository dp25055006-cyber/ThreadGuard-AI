from app.analyzer.thread_analyzer import analyze_thread
from app.analyzer.ml_analyzer import analyze_with_ml
from app.analyzer.text_analyzer import analyze_text

def test_ml_integration():
    result = analyze_with_ml(
        "Urgent! Verify your account immediately."
    )

    assert "prediction" in result
    assert "confidence" in result
    assert "probabilities" in result

    assert 0 <= result["confidence"] <= 1

def test_safe_thread():

    post = """
    Had a great day learning cybersecurity.
    Looking forward to building new projects.
    """

    result = analyze_thread(post)

    assert result["risk_score"] == 0
    assert result["risk_level"] == "LOW"


def test_phishing_thread():

    post = """
    Urgent! Verify your account now!
    https://instagram-security-check.example.com/login
    """

    result = analyze_thread(post)

    assert result["risk_score"] > 0
    assert result["risk_level"] in {
        "MEDIUM",
        "HIGH"
    }


def test_multiple_urls():

    post = """
    Check these links:
    https://google.com
    https://bit.ly/abc123
    """

    result = analyze_thread(post)

    assert len(
        result["url_analysis"]
    ) == 2

from app.analyzer.social_engineering import analyze_social_engineering


def test_social_engineering_urgency():
    text = "URGENT! Act now to protect your account."

    result = analyze_social_engineering(text)

    assert result["risk_score"] > 0
    assert "urgent" in result["urgency"]
    assert "act now" in result["urgency"]


def test_social_engineering_credentials():
    text = "Enter your password and OTP to verify your account."

    result = analyze_social_engineering(text)

    assert result["risk_score"] > 0
    assert len(result["credential_requests"]) > 0


def test_social_engineering_financial_request():
    text = "Send money now to receive your prize."

    result = analyze_social_engineering(text)

    assert result["risk_score"] > 0
    assert len(result["financial_requests"]) > 0


def test_safe_social_engineering_text():
    text = "I enjoyed learning cybersecurity today."

    result = analyze_social_engineering(text)

    assert result["risk_score"] == 0
    assert result["risk_level"] == "LOW"

def test_complete_thread_analysis():
    post = """
    URGENT!
    Your account will be suspended.
    Verify your account immediately.
    Enter your password now.

    https://instagram-security-check.example.com/login
    """

    result = analyze_thread(post)

    assert "text_analysis" in result
    assert "url_analysis" in result
    assert "social_engineering_analysis" in result

    assert result["risk_score"] > 0
    assert result["risk_level"] in {"LOW", "MEDIUM", "HIGH"}

def test_risk_explanation():
    post = """
    URGENT!
    Your account will be suspended.
    Verify your account immediately.
    Enter your password now.

    https://instagram-security-check.example.com/login
    """

    result = analyze_thread(post)

    assert "risk_reasons" in result
    assert len(result["risk_reasons"]) > 0

    assert "recommendation" in result
    assert len(result["recommendation"]) > 0

from app.analyzer.risk_scorer import calculate_risk_score


def test_risk_score_low():
    result = calculate_risk_score(0, 0, 0)

    assert result["risk_score"] == 0
    assert result["risk_level"] == "LOW"


def test_risk_score_medium():
    result = calculate_risk_score(20, 40, 60)

    assert 30 <= result["risk_score"] < 70
    assert result["risk_level"] == "MEDIUM"


def test_risk_score_high():
    result = calculate_risk_score(80, 90, 90)

    assert result["risk_score"] >= 70
    assert result["risk_level"] == "HIGH"


def test_risk_score_never_exceeds_100():
    result = calculate_risk_score(100, 100, 100)

    assert result["risk_score"] <= 100


def test_risk_breakdown_exists():
    result = calculate_risk_score(20, 40, 60)

    assert "breakdown" in result
    assert "text" in result["breakdown"]
    assert "url" in result["breakdown"]
    assert "social_engineering" in result["breakdown"]

def test_phishing_account_verification():
    result = analyze_text(
        "Urgent! Verify your account immediately."
    )

    assert "account_verification" in result["phishing_patterns"]
    assert result["phishing_score"] > 0


def test_phishing_credential_request():
    result = analyze_text(
        "Security alert! Enter your password to secure your account."
    )

    assert "credential_request" in result["phishing_patterns"]
    assert result["phishing_score"] > 0


def test_phishing_otp_request():
    result = analyze_text(
        "Send your OTP to complete account verification."
    )

    assert "otp_request" in result["phishing_patterns"]
    assert result["phishing_score"] > 0


def test_normal_verify_text_not_strong_phishing():
    result = analyze_text(
        "Please verify the information in your project report."
    )

    assert result["phishing_patterns"] == []

def test_impersonation_instagram_security():
    result = analyze_social_engineering(
        "Instagram Security: Your account is at risk."
    )

    assert "instagram security" in result["authority_impersonation"]


def test_impersonation_meta_support():
    result = analyze_social_engineering(
        "Meta Support: Verify your account immediately."
    )

    assert "meta support" in result["authority_impersonation"]


def test_impersonation_threads_security():
    result = analyze_social_engineering(
        "Threads Security: Your account will be suspended."
    )

    assert "threads security" in result["authority_impersonation"]

def test_social_engineering_fear():
    result = analyze_social_engineering(
        "Your account has been compromised. You will lose access."
    )

    assert len(result["fear_or_threat"]) >= 2
    assert result["risk_score"] > 0


def test_social_engineering_payment_details():
    result = analyze_social_engineering(
        "Update your payment details and credit card information."
    )

    assert "payment details" in result["financial_requests"]
    assert "credit card" in result["financial_requests"]


def test_social_engineering_reward_scam():
    result = analyze_social_engineering(
        "Congratulations! You have been selected. Claim your prize now."
    )

    assert "congratulations" in result["reward_patterns"]
    assert "claim your prize" in result["reward_patterns"]


def test_social_engineering_account_recovery():
    result = analyze_social_engineering(
        "Click here to restore your account and unlock your account."
    )

    assert "restore your account" in result["call_to_action"]
    assert "unlock your account" in result["call_to_action"]


def test_social_engineering_credential_variation():
    result = analyze_social_engineering(
       "Provide your credentials. Provide your verification code."
    )

    assert "provide your credentials" in result["credential_requests"]
    assert "provide your verification code" in result["credential_requests"]

def test_content_specific_risk_explanation():
    post = """
    URGENT!
    Your account will be suspended.
    Verify your account immediately.
    Enter your password.
    """

    result = analyze_thread(post)

    reasons = result["risk_reasons"]

    assert any(
        "verify or confirm an account" in reason
        for reason in reasons
    )

    assert any(
        "account credentials" in reason
        for reason in reasons
    )

    assert any(
        "account suspension" in reason
        for reason in reasons
    )


def test_informational_security_content_reduces_false_positive():
    post = """
    Cybersecurity awareness training teaches users how to
    identify phishing attacks and suspicious links.
    """

    result = analyze_thread(post)

    assert result["risk_level"] == "LOW"


def test_strong_rule_score_cannot_be_downgraded():
    from app.analyzer.fusion_engine import calculate_fused_risk

    result = calculate_fused_risk(
        rule_score=100,
        ml_result={
            "prediction": "PHISHING",
            "confidence": 0.49
        },
        threat_intel_score=0
    )

    assert result["risk_score"] >= 70
    assert result["risk_level"] == "HIGH"
    assert result["rule_floor_applied"] is True

def test_advanced_url_features():
    from app.analyzer.url_analyzer import (
        extract_url_features,
    )

    result = extract_url_features(
        "https://login.example.com/account/verify?id=1&token=2"
    )

    assert result["url_length"] > 0
    assert result["domain"] == "login.example.com"
    assert result["path"] == "/account/verify"
    assert result["query_parameter_count"] == 2
    assert result["subdomain_count"] == 1


def test_url_obfuscation_detection():
    from app.analyzer.url_analyzer import (
        detect_url_obfuscation,
    )

    result = detect_url_obfuscation(
        "https://example.com/%6cogin%2fverify"
    )

    assert "percent_encoding" in result


def test_punycode_detection():
    from app.analyzer.url_analyzer import (
        detect_lookalike_domain,
    )

    result = detect_lookalike_domain(
        "xn--pple-43d.example"
    )

    assert "domain_uses_idn_or_punycode" in result


def test_suspicious_tld_detection():
    from app.analyzer.url_analyzer import (
        detect_suspicious_tld,
    )

    result = detect_suspicious_tld(
        "account-security.xyz"
    )

    assert ".xyz" in result


def test_url_shortener_detection():
    from app.analyzer.url_analyzer import (
        detect_url_shortener,
    )

    result = detect_url_shortener(
        "bit.ly"
    )

    assert "known_url_shortener" in result


def test_brand_domain_mismatch_detection():
    from app.analyzer.url_analyzer import (
        detect_brand_domain_mismatch,
    )

    result = detect_brand_domain_mismatch(
        "Your Instagram account needs verification",
        "account-security.xyz",
    )

    assert "brand_domain_mismatch:instagram" in result


def test_advanced_phishing_context():
    from app.analyzer.text_analyzer import (
        detect_advanced_phishing_context,
    )

    result = detect_advanced_phishing_context(
        "Urgent security alert. "
        "Your account will be suspended."
    )

    assert "security alert" in result
    assert "account will be suspended" in result


def test_scam_campaign_detection():
    from app.analyzer.text_analyzer import (
        detect_scam_campaign_patterns,
    )

    result = detect_scam_campaign_patterns(
        "You are the lucky winner! "
        "Claim your reward now."
    )

    assert "you are the lucky winner" in result
    assert "claim your reward" in result

def test_detection_confidence_high():
    from app.analyzer.risk_scorer import (
        calculate_detection_confidence,
    )

    assert (
        calculate_detection_confidence(
            80, 70, 60
        )
        == "HIGH"
    )


def test_detection_confidence_low():
    from app.analyzer.risk_scorer import (
        calculate_detection_confidence,
    )

    assert (
        calculate_detection_confidence(
            80, 10, 10
        )
        == "LOW"
    )


def test_multi_signal_correlation_strong():
    from app.analyzer.risk_scorer import (
        detect_multi_signal_correlation,
    )

    result = detect_multi_signal_correlation(
        80, 70, 60
    )

    assert result["correlation_level"] == "STRONG"
    assert result["signal_count"] == 3


def test_false_positive_reduction():
    from app.analyzer.risk_scorer import (
        apply_false_positive_reduction,
    )

    assert (
        apply_false_positive_reduction(
            70,
            informational=True,
            trusted_url=False,
        )
        == 55
    )


def test_attack_type_classification():
    from app.analyzer.risk_scorer import (
        classify_attack_type,
    )

    result = classify_attack_type(
        {
            "phishing_patterns": [
                "credential_request"
            ],
            "scam_campaign_patterns": [
                "crypto giveaway"
            ],
        },
        [
            {
                "risk_score": 70,
                "indicators": [
                    "brand_domain_mismatch:instagram"
                ],
            }
        ],
        {
            "risk_score": 60
        },
    )

    assert "Phishing" in result
    assert "Scam" in result
    assert "Credential Theft" in result
    assert "Impersonation" in result
    assert "Malicious URL" in result
    assert "Social Engineering" in result


def test_threat_severity_classification():
    from app.analyzer.risk_scorer import (
        classify_threat_severity,
    )

    assert (
        classify_threat_severity(
            80,
            ["Credential Theft"]
        )
        == "CRITICAL"
    )

    assert (
        classify_threat_severity(
            50,
            ["Scam"]
        )
        == "MEDIUM"
    )