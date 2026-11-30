from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import shap

MODEL_PATH = Path(__file__).resolve().parent.parent / "ml" / "model.joblib"

FEATURE_LABELS = {
    "critical": "Critical Vulnerabilities",
    "high": "High Vulnerabilities",
    "moderate": "Moderate Vulnerabilities",
    "low": "Low Vulnerabilities",
    "maintenance_score": "Maintenance Score",
    "popularity_score": "Popularity Score",
    "dependency_health_score": "Dependency Health Score",
    "has_repository": "Has Repository",
    "has_maintainers": "Has Maintainers",
    "script_risk_level": "Script Risk Level",
    "maintenance_evidence_completeness": "Maintenance Evidence Completeness",
}

SCRIPT_RISK_MAP = {
    "none": 0,
    "review": 1,
    "suspicious": 2,
}

_cached_bundle = None
_cached_explainer = None
_load_failed = False


def _reset_cache():
    global _cached_bundle, _cached_explainer, _load_failed
    _cached_bundle = None
    _cached_explainer = None
    _load_failed = False


def _get_model_and_explainer():
    global _cached_bundle, _cached_explainer, _load_failed

    if _cached_bundle is not None and _cached_explainer is not None:
        return _cached_bundle, _cached_explainer

    if _load_failed or not MODEL_PATH.exists():
        return None, None

    try:
        bundle = joblib.load(MODEL_PATH)
        model = bundle["model"]
        explainer = shap.TreeExplainer(model)
        _cached_bundle = bundle
        _cached_explainer = explainer
        return _cached_bundle, _cached_explainer
    except Exception:
        _load_failed = True
        return None, None


def _extract_positive_shap(shap_values):
    if isinstance(shap_values, list):
        return np.asarray(shap_values[1])[0]
    arr = np.asarray(shap_values)
    if arr.ndim == 3:
        return arr[0, :, 1]
    return arr[0]


def _build_feature_row(result: dict) -> dict:
    popularity_raw = result.get("popularity_score")
    script_risk_str = str(
        (result.get("script_security") or {}).get("risk", "none")
    ).lower()

    return {
        "critical": int(result.get("critical", 0) or 0),
        "high": int(result.get("high", 0) or 0),
        "moderate": int(result.get("moderate", 0) or 0),
        "low": int(result.get("low", 0) or 0),
        "maintenance_score": float(result.get("maintenance_score", 0) or 0),
        "popularity_score": -1.0 if popularity_raw is None else float(popularity_raw),
        "dependency_health_score": float(result.get("dependency_health_score", 0) or 0),
        "has_repository": 1 if result.get("has_repository") else 0,
        "has_maintainers": 1 if result.get("has_maintainers") else 0,
        "script_risk_level": SCRIPT_RISK_MAP.get(script_risk_str, 0),
        "maintenance_evidence_completeness": float(
            result.get("maintenance_evidence_completeness", 0) or 0
        ),
    }


def predict_package_risk(result: dict) -> dict | None:
    bundle, explainer = _get_model_and_explainer()
    if bundle is None or explainer is None:
        return None

    try:
        model = bundle["model"]
        feature_columns = bundle["feature_columns"]
        row_dict = _build_feature_row(result)
        features_df = pd.DataFrame(
            [[row_dict[col] for col in feature_columns]],
            columns=feature_columns,
        )

        prob_class_1 = float(model.predict_proba(features_df)[0][1])
        risk_probability = round(max(0.0, min(100.0, prob_class_1 * 100.0)), 1)
        prediction = "high_risk" if risk_probability >= 50.0 else "low_risk"

        shap_values = explainer.shap_values(features_df)
        sample_shap = _extract_positive_shap(shap_values)

        contributions = sorted(
            zip(feature_columns, sample_shap.tolist()),
            key=lambda item: abs(item[1]),
            reverse=True,
        )[:3]

        top_factors = []
        for col, shap_val in contributions:
            impact = round(float(shap_val), 4)
            top_factors.append({
                "feature": FEATURE_LABELS.get(col, col),
                "value": row_dict[col],
                "impact": impact,
                "direction": "increases_risk" if impact > 0 else "reduces_risk",
            })

        return {
            "prediction": prediction,
            "risk_probability": risk_probability,
            "model": "RandomForestClassifier",
            "top_factors": top_factors,
        }
    except Exception:
        return None
