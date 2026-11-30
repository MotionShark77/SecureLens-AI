from pathlib import Path

from services import ml_service


def test_predict_package_risk_safe_package():
    ml_service._reset_cache()
    sample = {
        "critical": 0,
        "high": 0,
        "moderate": 0,
        "low": 0,
        "maintenance_score": 95,
        "popularity_score": 85.0,
        "dependency_health_score": 90,
        "has_repository": True,
        "has_maintainers": True,
        "script_security": {"risk": "none"},
        "maintenance_evidence_completeness": 100.0,
    }

    assessment = ml_service.predict_package_risk(sample)

    assert assessment is not None
    assert assessment["prediction"] == "low_risk"
    assert 0.0 <= assessment["risk_probability"] <= 100.0
    assert assessment["risk_probability"] < 50.0
    assert assessment["model"] == "RandomForestClassifier"
    assert 1 <= len(assessment["top_factors"]) <= 3

    for factor in assessment["top_factors"]:
        assert "feature" in factor
        assert "value" in factor
        assert isinstance(factor["impact"], float)
        assert factor["direction"] in {"increases_risk", "reduces_risk"}


def test_predict_package_risk_high_risk_package():
    ml_service._reset_cache()
    sample = {
        "critical": 2,
        "high": 3,
        "moderate": 1,
        "low": 0,
        "maintenance_score": 25,
        "popularity_score": 40.0,
        "dependency_health_score": 50,
        "has_repository": False,
        "has_maintainers": False,
        "script_security": {"risk": "suspicious"},
        "maintenance_evidence_completeness": 30.0,
    }

    assessment = ml_service.predict_package_risk(sample)

    assert assessment is not None
    assert assessment["prediction"] == "high_risk"
    assert 50.0 <= assessment["risk_probability"] <= 100.0
    assert assessment["model"] == "RandomForestClassifier"
    assert 1 <= len(assessment["top_factors"]) <= 3


def test_predict_package_risk_missing_model_returns_none(monkeypatch):
    ml_service._reset_cache()
    monkeypatch.setattr(
        ml_service,
        "MODEL_PATH",
        Path("/nonexistent/path/to/model.joblib"),
    )

    assessment = ml_service.predict_package_risk({"critical": 1})

    assert assessment is None
    ml_service._reset_cache()
