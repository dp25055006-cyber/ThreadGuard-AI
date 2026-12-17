from app.ml.predictor import predict_post


def analyze_with_ml(text: str) -> dict:
    """
    Analyze a post using the ThreadGuard ML classifier.
    """

    result = predict_post(text)

    return {
        "prediction": result["prediction"],
        "confidence": result["confidence"],
        "probabilities": result["probabilities"],
    }