from app.ml.preprocess import clean_text
from app.ml.predictor import predict_post


def test_clean_text():

    text = "URGENT! https://example.com LOGIN NOW!"

    result = clean_text(text)

    assert result == "urgent! login now!"


def test_ml_model_exists():

    result = predict_post(
        "Urgent! Verify your account immediately."
    )

    assert "prediction" in result
    assert "confidence" in result
    assert "probabilities" in result


def test_prediction_is_valid():

    result = predict_post(
        "Congratulations! You won a free prize!"
    )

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

    assert result["prediction"] in valid_labels


def test_confidence_range():

    result = predict_post(
        "This is a normal cybersecurity discussion."
    )

    assert 0 <= result["confidence"] <= 1