import pandas as pd

from scipy.sparse import hstack

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
)
from sklearn.model_selection import StratifiedKFold
from sklearn.preprocessing import StandardScaler

from app.ml.features import extract_security_features
from app.ml.preprocess import clean_text


DATASET_PATH = "data/sample_posts.csv"


def run_cross_validation_v2():

    print("\n========================================")
    print("   THREADGUARD AI MODEL V2 VALIDATION")
    print("========================================")

    df = pd.read_csv(
        DATASET_PATH
    )

    texts = df["text"].apply(
        clean_text
    )

    labels = df["label"]

    security_features = pd.DataFrame(
        [
            extract_security_features(text)
            for text in df["text"]
        ]
    )

    print(
        f"\nDataset size: {len(df)} posts"
    )

    print(
        f"Security features: "
        f"{len(security_features.columns)}"
    )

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

    for fold_number, (
        train_index,
        test_index,
    ) in enumerate(
        cross_validator.split(
            texts,
            labels,
        ),
        start=1,
    ):

        X_train_text = texts.iloc[
            train_index
        ]

        X_test_text = texts.iloc[
            test_index
        ]

        y_train = labels.iloc[
            train_index
        ]

        y_test = labels.iloc[
            test_index
        ]

        X_train_security = security_features.iloc[
            train_index
        ]

        X_test_security = security_features.iloc[
            test_index
        ]

        vectorizer = TfidfVectorizer(
            ngram_range=(1, 2),
            min_df=1,
            max_df=0.95,
            sublinear_tf=True,
        )

        X_train_text_matrix = vectorizer.fit_transform(
            X_train_text
        )

        X_test_text_matrix = vectorizer.transform(
            X_test_text
        )

        scaler = StandardScaler()

        X_train_security_scaled = scaler.fit_transform(
            X_train_security
        )

        X_test_security_scaled = scaler.transform(
            X_test_security
        )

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

        classifier.fit(
            X_train_combined,
            y_train,
        )

        predictions = classifier.predict(
            X_test_combined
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

        accuracy_scores.append(
            accuracy
        )

        precision_scores.append(
            precision
        )

        recall_scores.append(
            recall
        )

        f1_scores.append(
            f1
        )

        print(
            f"\nFold {fold_number}"
        )

        print(
            f"Training samples : "
            f"{len(train_index)}"
        )

        print(
            f"Testing samples  : "
            f"{len(test_index)}"
        )

        print(
            f"Accuracy         : "
            f"{accuracy:.2%}"
        )

        print(
            f"Macro Precision  : "
            f"{precision:.2%}"
        )

        print(
            f"Macro Recall     : "
            f"{recall:.2%}"
        )

        print(
            f"Macro F1         : "
            f"{f1:.2%}"
        )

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
    print("        MODEL V2 CV SUMMARY")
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

    print("\nAccuracy by fold:")

    for index, score in enumerate(
        accuracy_scores,
        start=1,
    ):
        print(
            f"Fold {index}: "
            f"{score:.2%}"
        )

    print("\nMacro F1 by fold:")

    for index, score in enumerate(
        f1_scores,
        start=1,
    ):
        print(
            f"Fold {index}: "
            f"{score:.2%}"
        )

    print("\n========================================")


if __name__ == "__main__":
    run_cross_validation_v2()