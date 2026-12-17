import os

import joblib
import pandas as pd

from sklearn.compose import ColumnTransformer
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from app.ml.features import extract_security_features
from app.ml.preprocess import clean_text


DATASET_PATH = "data/sample_posts.csv"
MODEL_PATH = "models/threadguard_model_v2.pkl"


def build_feature_dataframe(texts):
    """
    Convert posts into security feature rows.
    """

    feature_rows = []

    for text in texts:

        features = extract_security_features(
            text
        )

        feature_rows.append(features)

    return pd.DataFrame(
        feature_rows
    )


def train_model_v2():

    print("\n========================================")
    print("     THREADGUARD AI MODEL V2 TRAINING")
    print("========================================")

    df = pd.read_csv(
        DATASET_PATH
    )

    print(
        f"\nDataset size: {len(df)} posts"
    )

    print("\nClass distribution:")

    print(
        df["label"].value_counts()
    )

    texts = df["text"].apply(
        clean_text
    )

    labels = df["label"]

    security_features = build_feature_dataframe(
        df["text"]
    )

    print("\nSecurity feature count:")

    print(
        len(security_features.columns)
    )

    print("\nSecurity features:")

    print(
        list(security_features.columns)
    )

    X_train_text, X_test_text, y_train, y_test = train_test_split(
        texts,
        labels,
        test_size=0.20,
        random_state=42,
        stratify=labels,
    )

    train_indices = X_train_text.index
    test_indices = X_test_text.index

    X_train_security = security_features.loc[
        train_indices
    ]

    X_test_security = security_features.loc[
        test_indices
    ]

    # TF-IDF text pipeline
    text_pipeline = Pipeline(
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
        ]
    )

    X_train_text_matrix = text_pipeline.fit_transform(
        X_train_text
    )

    X_test_text_matrix = text_pipeline.transform(
        X_test_text
    )

    # Scale numerical security features
    scaler = StandardScaler()

    X_train_security_scaled = scaler.fit_transform(
        X_train_security
    )

    X_test_security_scaled = scaler.transform(
        X_test_security
    )

    # Combine text + security features
    from scipy.sparse import hstack

    X_train_combined = hstack(
        [
            X_train_text_matrix,
            X_train_security_scaled,
        ]
    )

    X_test_combined = hstack(
        [
            X_test_text_matrix,
            X_test_security_scaled,
        ]
    )

    classifier = LogisticRegression(
        max_iter=3000,
        class_weight="balanced",
    )

    print("\nTraining Model V2...")

    classifier.fit(
        X_train_combined,
        y_train,
    )

    print("Training complete.")

    predictions = classifier.predict(
        X_test_combined
    )

    from sklearn.metrics import (
        accuracy_score,
        classification_report,
    )

    accuracy = accuracy_score(
        y_test,
        predictions,
    )

    print("\n========================================")
    print("              MODEL V2 RESULTS")
    print("========================================")

    print(
        f"\nAccuracy: {accuracy:.2%}"
    )

    print(
        "\n========== CLASSIFICATION REPORT ==========\n"
    )

    print(
        classification_report(
            y_test,
            predictions,
            zero_division=0,
        )
    )

    model_data = {
        "text_pipeline": text_pipeline,
        "security_scaler": scaler,
        "classifier": classifier,
        "feature_columns": list(
            security_features.columns
        ),
    }

    os.makedirs(
        "models",
        exist_ok=True,
    )

    joblib.dump(
        model_data,
        MODEL_PATH,
    )

    print("\n========================================")
    print("Model V2 saved successfully.")
    print(
        f"Path: {MODEL_PATH}"
    )
    print("========================================")


if __name__ == "__main__":
    train_model_v2()