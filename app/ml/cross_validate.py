import pandas as pd

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
)
from sklearn.model_selection import StratifiedKFold
from sklearn.pipeline import Pipeline

from app.ml.preprocess import clean_text


DATASET_PATH = "data/sample_posts.csv"


def create_model():
    """
    Create a fresh ThreadGuard ML pipeline.
    """

    return Pipeline(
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


def run_cross_validation():
    print("\n========================================")
    print("     THREADGUARD AI CROSS-VALIDATION")
    print("========================================")

    # Load dataset
    df = pd.read_csv(DATASET_PATH)

    X = df["text"].apply(clean_text)
    y = df["label"]

    print(f"\nDataset size: {len(df)} posts")
    print(f"Number of classes: {y.nunique()}")

    print("\nClass distribution:")
    print(y.value_counts())

    # 5-fold stratified cross-validation
    cross_validator = StratifiedKFold(
        n_splits=5,
        shuffle=True,
        random_state=42,
    )

    accuracy_scores = []
    precision_scores = []
    recall_scores = []
    f1_scores = []

    print("\n========================================")
    print("              FOLD RESULTS")
    print("========================================")

    for fold_number, (train_index, test_index) in enumerate(
        cross_validator.split(X, y),
        start=1,
    ):

        X_train = X.iloc[train_index]
        X_test = X.iloc[test_index]

        y_train = y.iloc[train_index]
        y_test = y.iloc[test_index]

        model = create_model()

        model.fit(
            X_train,
            y_train,
        )

        predictions = model.predict(
            X_test
        )

        accuracy = accuracy_score(
            y_test,
            predictions,
        )

        precision = precision_score(
            y_test,
            predictions,
            average="macro",
            zero_division=0,
        )

        recall = recall_score(
            y_test,
            predictions,
            average="macro",
            zero_division=0,
        )

        f1 = f1_score(
            y_test,
            predictions,
            average="macro",
            zero_division=0,
        )

        accuracy_scores.append(accuracy)
        precision_scores.append(precision)
        recall_scores.append(recall)
        f1_scores.append(f1)

        print(f"\nFold {fold_number}")
        print(f"Training samples : {len(X_train)}")
        print(f"Testing samples  : {len(X_test)}")
        print(f"Accuracy         : {accuracy:.2%}")
        print(f"Macro Precision  : {precision:.2%}")
        print(f"Macro Recall     : {recall:.2%}")
        print(f"Macro F1         : {f1:.2%}")

    # Calculate averages
    average_accuracy = sum(
        accuracy_scores
    ) / len(accuracy_scores)

    average_precision = sum(
        precision_scores
    ) / len(precision_scores)

    average_recall = sum(
        recall_scores
    ) / len(recall_scores)

    average_f1 = sum(
        f1_scores
    ) / len(f1_scores)

    print("\n========================================")
    print("          CROSS-VALIDATION SUMMARY")
    print("========================================")

    print(
        f"\nAverage Accuracy: "
        f"{average_accuracy:.2%}"
    )

    print(
        f"Average Macro Precision: "
        f"{average_precision:.2%}"
    )

    print(
        f"Average Macro Recall: "
        f"{average_recall:.2%}"
    )

    print(
        f"Average Macro F1: "
        f"{average_f1:.2%}"
    )

    print("\n========================================")

    print("\nAccuracy by fold:")

    for index, score in enumerate(
        accuracy_scores,
        start=1,
    ):
        print(
            f"Fold {index}: {score:.2%}"
        )

    print("\nMacro F1 by fold:")

    for index, score in enumerate(
        f1_scores,
        start=1,
    ):
        print(
            f"Fold {index}: {score:.2%}"
        )

    print("\n========================================")


if __name__ == "__main__":
    run_cross_validation()