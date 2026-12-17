from app.threat_intel.indicator_db import (
    check_domain_reputation,
    check_url_reputation,
)
from app.threat_intel.reputation import analyze_indicator
from app.threat_intel.analyzer import (
    analyze_threat_intelligence,
)


def test_known_bad_domain():
    result = check_domain_reputation(
        "login-security-check.example"
    )

    assert result["found"] is True
    assert result["reputation"] == "MALICIOUS"


def test_unknown_domain():
    result = check_domain_reputation(
        "example.com"
    )

    assert result["found"] is False
    assert result["reputation"] == "UNKNOWN"


def test_known_bad_url():
    result = check_url_reputation(
        "https://login-security-check.example/verify"
    )

    assert result["found"] is True
    assert result["reputation"] == "MALICIOUS"


def test_unknown_url():
    result = check_url_reputation(
        "https://example.com"
    )

    assert result["found"] is False
    assert result["reputation"] == "UNKNOWN"


def test_indicator_analysis():
    result = analyze_indicator(
        url="https://login-security-check.example/verify",
        domain="login-security-check.example",
    )

    assert result["risk_score"] == 100
    assert result["risk_level"] == "HIGH"
    assert len(result["indicators"]) >= 2


def test_empty_url_results():
    result = analyze_threat_intelligence([])

    assert result["risk_score"] == 0
    assert result["risk_level"] == "LOW"
    assert result["results"] == []


def test_threat_intelligence_analyzer():
    result = analyze_threat_intelligence(
        [
            {
                "url": "https://login-security-check.example/verify",
                "domain": "login-security-check.example",
            }
        ]
    )

    assert result["risk_score"] == 100
    assert result["risk_level"] == "HIGH"
    assert len(result["results"]) == 1

def test_trusted_domain():
    result = check_domain_reputation(
        "instagram.com"
    )

    assert result["found"] is True
    assert result["reputation"] == "TRUSTED"
    assert result["severity"] == "LOW"


def test_malicious_domain_severity():
    result = check_domain_reputation(
        "login-security-check.example"
    )

    assert result["reputation"] == "MALICIOUS"
    assert result["severity"] == "HIGH"


def test_unknown_domain_severity():
    result = check_domain_reputation(
        "unknown-example.com"
    )

    assert result["reputation"] == "UNKNOWN"
    assert result["severity"] == "NONE"

def test_trusted_domain_does_not_add_risk():
    result = analyze_indicator(
        url="https://instagram.com",
        domain="instagram.com",
    )

    assert result["risk_score"] == 0
    assert result["risk_level"] == "LOW"


def test_ti_specific_malicious_explanations():
    result = analyze_indicator(
        url="https://login-security-check.example/verify",
        domain="login-security-check.example",
    )

    assert any(
        "known malicious URL" in indicator
        for indicator in result["indicators"]
    )

    assert any(
        "known malicious domain" in indicator
        for indicator in result["indicators"]
    )


def test_unknown_indicator_remains_neutral():
    result = analyze_indicator(
        url="https://unknown-example.com/test",
        domain="unknown-example.com",
    )

    assert result["risk_score"] == 0
    assert result["risk_level"] == "LOW"
    assert result["indicators"] == []

def test_external_ti_malicious_response():
    from app.threat_intel.reputation import (
        normalize_external_result,
    )

    result = normalize_external_result(
        {
            "reputation": "malicious",
            "severity": "high",
            "source": "Mock External TI",
        },
        "https://evil.example/login",
        "url",
    )

    assert result["found"] is True
    assert result["reputation"] == "MALICIOUS"
    assert result["severity"] == "HIGH"
    assert result["indicator_type"] == "url"


def test_external_ti_unknown_response():
    from app.threat_intel.reputation import (
        normalize_external_result,
    )

    result = normalize_external_result(
        {
            "reputation": "unknown",
            "severity": "none",
        },
        "unknown.example",
        "domain",
    )

    assert result["found"] is False
    assert result["reputation"] == "UNKNOWN"
    assert result["severity"] == "NONE"


def test_external_ti_suspicious_response():
    from app.threat_intel.reputation import (
        normalize_external_result,
    )

    result = normalize_external_result(
        {
            "reputation": "suspicious",
            "severity": "medium",
            "source": "Mock External TI",
        },
        "suspicious.example",
        "domain",
    )

    assert result["found"] is True
    assert result["reputation"] == "SUSPICIOUS"
    assert result["severity"] == "MEDIUM"