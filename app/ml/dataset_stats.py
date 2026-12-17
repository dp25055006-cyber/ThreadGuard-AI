import pandas as pd


DATASET_PATH = "data/sample_posts.csv"


def show_dataset_stats():

    df = pd.read_csv(DATASET_PATH)

    print("\n========================================")
    print("       THREADGUARD DATASET STATS")
    print("========================================")

    print(f"\nTotal posts: {len(df)}")

    print("\nClasses:")
    print(df["label"].value_counts())

    print("\nSeverity distribution:")
    print(df["severity"].value_counts())

    print("\nURL distribution:")
    print(df["has_url"].value_counts())

    print("\nMissing values:")
    print(df.isnull().sum())

    print("\nDuplicate texts:")
    print(df["text"].duplicated().sum())

    print("\n========================================")


if __name__ == "__main__":
    show_dataset_stats()