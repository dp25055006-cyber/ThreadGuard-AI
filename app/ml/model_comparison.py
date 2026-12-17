def show_model_comparison():
    print("\n========================================")
    print("      THREADGUARD AI MODEL COMPARISON")
    print("========================================")

    print("\nMODEL V1 - BASELINE")
    print("----------------------------------------")
    print("Architecture : TF-IDF + Logistic Regression")
    print("Dataset      : 320 posts")
    print("CV folds     : 5")
    print("CV Accuracy  : 82.50%")
    print("CV Macro F1  : 82.51%")

    print("\nMODEL V2 - SECURITY-AWARE")
    print("----------------------------------------")
    print("Architecture : TF-IDF + Security Features")
    print("Security features: 26")
    print("Dataset      : 320 posts")
    print("CV folds     : 5")
    print("CV Accuracy  : 75.94%")
    print("CV Macro F1  : 76.39%")

    print("\n========================================")
    print("              WINNER")
    print("========================================")

    print("\nV1 BASELINE")

    print(
        "\nV1 performed better than V2 "
        "on the current synthetic dataset."
    )

    print(
        "\nThe V2 security features will not replace "
        "the baseline model at this stage."
    )

    print("\n========================================")


if __name__ == "__main__":
    show_model_comparison()