from app.analyzer.campaign_detector import (
    detect_campaign_patterns,
    analyze_account_activity,
)


def test_empty_campaign():
    result = detect_campaign_patterns([])

    assert result["campaign_detected"] is False
    assert result["campaign_score"] == 0
    assert result["campaign_level"] == "LOW"
    assert result["post_count"] == 0


def test_repeated_domain():
    posts = [
        {
            "text": "Claim your reward https://fake-example.com/claim",
            "username": "user_one",
        },
        {
            "text": "Limited offer https://fake-example.com/login",
            "username": "user_two",
        },
    ]

    result = detect_campaign_patterns(posts)

    assert "REPEATED_DOMAIN" in result["signals"]
    assert result["campaign_detected"] is True
    assert result["campaign_score"] >= 40


def test_repeated_account():
    posts = [
        {
            "text": "Urgent security alert",
            "username": "suspicious_account",
        },
        {
            "text": "Verify your account now",
            "username": "suspicious_account",
        },
    ]

    result = detect_campaign_patterns(posts)

    assert "REPEATED_ACCOUNT" in result["signals"]
    assert result["campaign_detected"] is True
    assert result["campaign_score"] >= 30


def test_repeated_language():
    posts = [
        {
            "text": "claim your reward now",
            "username": "user_one",
        },
        {
            "text": "Please claim your reward today",
            "username": "user_two",
        },
    ]

    result = detect_campaign_patterns(posts)

    assert "REPEATED_LANGUAGE" in result["signals"]
    assert result["campaign_detected"] is True
    assert result["campaign_score"] >= 30


def test_account_activity():
    posts = [
        {
            "text": "Urgent security alert",
            "username": "test_account",
            "risk_score": 80,
            "risk_level": "HIGH",
        },
        {
            "text": "Verify your account",
            "username": "test_account",
            "risk_score": 60,
            "risk_level": "MEDIUM",
        },
        {
            "text": "Hello everyone",
            "username": "another_account",
            "risk_score": 10,
            "risk_level": "LOW",
        },
    ]

    result = analyze_account_activity(posts)

    assert isinstance(result, dict)
    assert result["account_count"] == 2

    accounts = result["accounts"]

    test_account = next(
        item
        for item in accounts
        if item["account"] == "test_account"
    )

    another_account = next(
        item
        for item in accounts
        if item["account"] == "another_account"
    )

    assert test_account["post_count"] == 2
    assert test_account["repeated"] is True

    assert another_account["post_count"] == 1
    assert another_account["repeated"] is False