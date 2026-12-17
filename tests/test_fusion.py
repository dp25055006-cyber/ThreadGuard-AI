from app.analyzer.fusion_engine import (
    get_ml_risk_score,
    calculate_fused_risk,
)
from app.analyzer.risk_scorer import calculate_risk_score

def test_ml_safe_score():
    result = get_ml_risk_score(
        {
            "prediction": "SAFE",
            "confidence": 0.90,
        }
    )

    assert result == 0


def test_ml_phishing_score():
    result = get_ml_risk_score(
        {
            "prediction": "PHISHING",
            "confidence": 1.0,
        }
    )

    assert result == 80


def test_ml_confidence_affects_score():
    result = get_ml_risk_score(
        {
            "prediction": "PHISHING",
            "confidence": 0.50,
        }
    )

    assert result == 40


def test_fusion_returns_required_fields():

    result = calculate_fused_risk(

        rule_score=50,

        ml_result={
            "prediction": "PHISHING",
            "confidence": 0.50,
        },

        threat_intel_score=0,
    )

    assert "risk_score" in result
    assert "risk_level" in result
    assert "signals" in result
    assert "weights" in result
    assert "contributions" in result


def test_fusion_score_range():

    result = calculate_fused_risk(

        rule_score=100,

        ml_result={
            "prediction": "MALICIOUS_URL",
            "confidence": 1.0,
        },

        threat_intel_score=100,
    )

    assert 0 <= result["risk_score"] <= 100


def test_ti_override():

    result = calculate_fused_risk(

        rule_score=10,

        ml_result={
            "prediction": "SAFE",
            "confidence": 0.90,
        },

        threat_intel_score=100,
    )

    assert result["risk_score"] >= 70
    assert result["risk_level"] == "HIGH"
    assert result["ti_override"] is True


def test_no_ti_override():

    result = calculate_fused_risk(

        rule_score=50,

        ml_result={
            "prediction": "SAFE",
            "confidence": 0.90,
        },

        threat_intel_score=0,
    )

    assert result["ti_override"] is False

def test_reward_financial_correlation():
    social_result = {
        "urgency": [],
        "fear_or_threat": [],
        "authority_impersonation": [],
        "credential_requests": [],
        "call_to_action": [],
        "reward_patterns": ["you have won"],
        "financial_requests": ["pay a fee"],
    }

    result = calculate_risk_score(
        10,
        10,
        40,
        [],
        social_result
    )

    assert result["breakdown"]["correlation"]["bonus"] == 25

    assert (
        "A reward or prize claim is combined with a "
        "financial request."
        in result["breakdown"]["correlation"]["reasons"]
    )


def test_suspicious_url_social_engineering_correlation():
    social_result = {
        "urgency": ["urgent"],
        "fear_or_threat": [],
        "authority_impersonation": [],
        "credential_requests": [],
        "call_to_action": ["click here"],
        "reward_patterns": [],
        "financial_requests": [],
    }

    url_results = [
        {
            "risk_level": "HIGH"
        }
    ]

    result = calculate_risk_score(
        10,
        80,
        30,
        url_results,
        social_result
    )

    assert (
        "A suspicious URL is combined with social-engineering "
        "pressure or a call-to-action."
        in result["breakdown"]["correlation"]["reasons"]
    )


def test_account_threat_verification_credentials_correlation():
    social_result = {
        "urgency": [],
        "fear_or_threat": ["account will be suspended"],
        "authority_impersonation": [],
        "credential_requests": ["send your password"],
        "call_to_action": ["verify your account"],
        "reward_patterns": [],
        "financial_requests": [],
    }

    result = calculate_risk_score(
        20,
        20,
        50,
        [],
        social_result
    )

    assert (
        "Account threat combined with account "
        "verification and a credential request."
        in result["breakdown"]["correlation"]["reasons"]
    )