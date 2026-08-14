"""
train_model.py
---------------
Trains a RandomForestClassifier on the generated URL feature dataset
and saves the trained model + feature list to disk (model.joblib) for
the Flask app to load at request time.
"""

import pandas as pd
import joblib
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, accuracy_score, confusion_matrix

from features import FEATURE_NAMES


def main():
    df = pd.read_csv("dataset.csv")

    X = df[FEATURE_NAMES]
    y = df["label"]

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    clf = RandomForestClassifier(
        n_estimators=200,
        max_depth=10,
        random_state=42,
        class_weight="balanced",
    )
    clf.fit(X_train, y_train)

    y_pred = clf.predict(X_test)
    acc = accuracy_score(y_test, y_pred)
    print(f"Test accuracy: {acc:.3f}\n")
    print("Classification report:")
    print(classification_report(y_test, y_pred, target_names=["legitimate", "phishing"]))
    print("Confusion matrix:")
    print(confusion_matrix(y_test, y_pred))

    # Feature importance - useful for the report's "Testing" section
    importances = sorted(
        zip(FEATURE_NAMES, clf.feature_importances_),
        key=lambda x: -x[1],
    )
    print("\nTop features by importance:")
    for name, imp in importances[:8]:
        print(f"  {name:30s} {imp:.3f}")

    joblib.dump({"model": clf, "feature_names": FEATURE_NAMES}, "model.joblib")
    print("\nSaved trained model to model.joblib")


if __name__ == "__main__":
    main()
