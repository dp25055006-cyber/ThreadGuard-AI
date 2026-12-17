import os
import pandas as pd
import joblib
import matplotlib.pyplot as plt

from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    ConfusionMatrixDisplay,
)

from app.ml.preprocess import clean_text


DATASET_PATH = "data/sample_posts.csv"
MODEL_PATH = "models/threadguard_model.pkl"
CONFUSION_MATRIX_PATH = "models/confusion_matrix.png"


def evaluate_model():
    df = pd.read_csv(DATASET_PATH)

    X = df["text"].apply(clean_text)
    y = df["label"]

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.20,
        random_state=42,
        stratify=y,
    )

    model = joblib.load(MODEL_PATH)

    predictions = model.predict(X_test)

    accuracy = accuracy_score(y_test, predictions)

    print("\n========================================")
    print("       THREADGUARD AI ML EVALUATION")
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

    matrix = confusion_matrix(
        y_test,
        predictions,
        labels=model.classes_,
    )

    print("\n========== CONFUSION MATRIX ==========\n")

    print("Labels:")
    print(list(model.classes_))

    print(matrix)

    # Create confusion matrix image
    display = ConfusionMatrixDisplay(
        confusion_matrix=matrix,
        display_labels=model.classes_,
    )

    fig, ax = plt.subplots(figsize=(10, 8))

    display.plot(
        ax=ax,
        xticks_rotation=45,
    )

    plt.title("ThreadGuard AI - Confusion Matrix")
    plt.tight_layout()

    os.makedirs("models", exist_ok=True)

    plt.savefig(
        CONFUSION_MATRIX_PATH,
        dpi=150,
        bbox_inches="tight",
    )

    plt.close()

    print(
        f"\nConfusion matrix image saved to:"
        f"\n{CONFUSION_MATRIX_PATH}"
    )

    print("\n========================================")


if __name__ == "__main__":
    evaluate_model()