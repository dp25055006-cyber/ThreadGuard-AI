import pandas as pd


def test_dataset_exists():
    df = pd.read_csv("data/sample_posts.csv")

    assert len(df) > 0


def test_required_columns_exist():
    df = pd.read_csv("data/sample_posts.csv")

    required_columns = {
        "id",
        "text",
        "label",
        "severity",
        "has_url",
        "source",
    }

    assert required_columns.issubset(df.columns)


def test_text_is_not_empty():
    df = pd.read_csv("data/sample_posts.csv")

    assert df["text"].notna().all()
    assert (df["text"].str.strip() != "").all()


def test_labels_are_valid():
    df = pd.read_csv("data/sample_posts.csv")

    valid_labels = {
        "SAFE",
        "PHISHING",
        "SCAM",
        "SOCIAL_ENGINEERING",
        "IMPERSONATION",
        "MALICIOUS_URL",
        "GIVEAWAY_SCAM",
        "INVESTMENT_SCAM",
    }

    assert set(df["label"]).issubset(valid_labels)


def test_severity_is_valid():
    df = pd.read_csv("data/sample_posts.csv")

    valid_severity = {
        "LOW",
        "MEDIUM",
        "HIGH",
    }

    assert set(df["severity"]).issubset(valid_severity)


def test_has_url_is_binary():
    df = pd.read_csv("data/sample_posts.csv")

    assert set(df["has_url"]).issubset({0, 1})