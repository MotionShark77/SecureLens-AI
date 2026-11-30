import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import shap
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split


FEATURE_COLUMNS = [
    "critical",
    "high",
    "moderate",
    "low",
    "maintenance_score",
    "popularity_score",
    "dependency_health_score",
    "has_repository",
    "has_maintainers",
    "script_risk_level",
    "maintenance_evidence_completeness",
]
TARGET_COLUMN = "is_high_risk"


def _extract_positive_shap(shap_values):
    if isinstance(shap_values, list):
        return np.asarray(shap_values[1])[0]
    arr = np.asarray(shap_values)
    if arr.ndim == 3:
        return arr[0, :, 1]
    return arr[0]


def main():
    ml_dir = Path(__file__).resolve().parent
    dataset_path = ml_dir / "data" / "training_dataset.csv"

    df = pd.read_csv(dataset_path)
    X = df[FEATURE_COLUMNS]
    y = df[TARGET_COLUMN]

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.2,
        stratify=y,
        random_state=42,
    )

    model = RandomForestClassifier(
        n_estimators=200,
        random_state=42,
        class_weight="balanced",
    )
    model.fit(X_train, y_train)

    y_pred = model.predict(X_test)
    y_prob = model.predict_proba(X_test)[:, 1]

    metrics = {
        "dataset_rows": int(len(df)),
        "train_rows": int(len(X_train)),
        "test_rows": int(len(X_test)),
        "class_balance": {
            "0": int((y == 0).sum()),
            "1": int((y == 1).sum()),
        },
        "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
        "precision": round(float(precision_score(y_test, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_test, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_test, y_pred, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_test, y_prob)), 4),
    }

    print("Evaluation Metrics (Test Set):")
    print(json.dumps(metrics, indent=2))

    explainer = shap.TreeExplainer(model)
    sample_row = X_test.iloc[[0]]
    shap_values = explainer.shap_values(sample_row)
    sample_shap = _extract_positive_shap(shap_values)

    contributions = sorted(
        zip(FEATURE_COLUMNS, sample_row.iloc[0].tolist(), sample_shap.tolist()),
        key=lambda item: abs(item[2]),
        reverse=True,
    )

    sample_meta = df.loc[X_test.index[0]]
    print(
        f"\nSample SHAP Explanation for {sample_meta['ecosystem']}:{sample_meta['package_name']}@{sample_meta['version']} "
        f"(actual={int(sample_meta[TARGET_COLUMN])}, predicted_prob={y_prob[0]:.4f}):"
    )
    for feature, value, shap_val in contributions[:3]:
        print(f"  - {feature} = {value} -> SHAP contribution: {shap_val:+.4f}")

    model_path = ml_dir / "model.joblib"
    joblib.dump(
        {"model": model, "feature_columns": FEATURE_COLUMNS},
        model_path,
    )

    metrics_path = ml_dir / "metrics.json"
    with open(metrics_path, "w", encoding="utf-8") as f:
        json.dump(metrics, f, indent=2)

    print(f"\nSaved model to {model_path}")
    print(f"Saved metrics to {metrics_path}")


if __name__ == "__main__":
    main()
