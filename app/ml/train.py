import os

import joblib
import pandas as pd

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, classification_report
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

from app.ml.preprocess import clean_text


DATASET_PATH = "data/sample_posts.csv"
MODEL_PATH = "models/threadguard_model.pkl"


def train_model():
    print("\n========================================")
    print("       THREADGUARD AI ML TRAINING")
    print("========================================")

    # Load dataset
    df = pd.read_csv(DATASET_PATH)

    print(f"\nDataset size: {len(df)} posts")

    print("\nClass distribution:")
    print(df["label"].value_counts())

    # Prepare text and labels
    X = df["text"].apply(clean_text)
    y = df["label"]

    # Split dataset
    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.20,
        random_state=42,
        stratify=y,
    )

    print("\nTraining samples:", len(X_train))
    print("Testing samples :", len(X_test))

    # Create ML pipeline
    model = Pipeline(
        [
            (
                "tfidf",
                TfidfVectorizer(
                    ngram_range=(1, 2),
                    min_df=1,
                    max_df=0.95,
                    sublinear_tf=True,
                ),
            ),
            (
                "classifier",
                LogisticRegression(
                    max_iter=2000,
                    class_weight="balanced",
                ),
            ),
        ]
    )

    # Train
    print("\nTraining model...")

    model.fit(
        X_train,
        y_train,
    )

    print("Training complete.")

    # Evaluate
    predictions = model.predict(X_test)

    accuracy = accuracy_score(
        y_test,
        predictions,
    )

    print("\n========================================")
    print("              RESULTS")
    print("========================================")

    print(f"\nAccuracy: {accuracy:.2%}")

    print("\n========== CLASSIFICATION REPORT ==========\n")

    print(
        classification_report(
            y_test,
            predictions,
            zero_division=0,
        )
    )

    # Save model
    os.makedirs(
        "models",
        exist_ok=True,
    )

    joblib.dump(
        model,
        MODEL_PATH,
    )

    print("\n========================================")
    print("Model saved successfully.")
    print(f"Path: {MODEL_PATH}")
    print("========================================")


if __name__ == "__main__":
    train_model()