import os
import joblib

from app.ml.preprocess import clean_text


MODEL_PATH = "models/threadguard_model.pkl"


def load_model():

    if not os.path.exists(MODEL_PATH):
        raise FileNotFoundError(
            "ML model not found. "
            "Run: python -m app.ml.train"
        )

    return joblib.load(
        MODEL_PATH
    )


def predict_post(text: str) -> dict:

    model = load_model()

    cleaned_text = clean_text(text)

    prediction = model.predict(
        [cleaned_text]
    )[0]

    probabilities = model.predict_proba(
        [cleaned_text]
    )[0]

    classes = model.classes_

    probability_map = {
        label: round(
            float(probability),
            4
        )
        for label, probability
        in zip(classes, probabilities)
    }

    confidence = max(
        probability_map.values()
    )

    return {
        "text": text,
        "prediction": prediction,
        "confidence": round(
            confidence,
            4
        ),
        "probabilities": probability_map,
    }