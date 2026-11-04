from services.project_service import calculate_project_score


def test_project_score_with_complete_evidence():
    dependencies = [
        {
            "trust_score": 80,
            "vulnerability_score": 100,
            "maintenance_score": 80,
            "maintenance_evidence_completeness": 100,
            "popularity_score": 60,
            "dependency_health_score": 90
        },
        {
            "trust_score": 90,
            "vulnerability_score": 100,
            "maintenance_score": 90,
            "maintenance_evidence_completeness": 100,
            "popularity_score": 70,
            "dependency_health_score": 95
        }
    ]

    result = calculate_project_score(dependencies)

    assert result["trust_score"] == 85
    assert result["confidence"] == 100
    assert result["risk"] == "low"


def test_project_score_with_missing_popularity():
    dependencies = [
        {
            "trust_score": 73.89,
            "vulnerability_score": 93,
            "maintenance_score": 20,
            "maintenance_evidence_completeness": 100,
            "popularity_score": None,
            "dependency_health_score": 100
        },
        {
            "trust_score": 72.22,
            "vulnerability_score": 100,
            "maintenance_score": 0,
            "maintenance_evidence_completeness": 100,
            "popularity_score": None,
            "dependency_health_score": 100
        }
    ]

    result = calculate_project_score(dependencies)

    assert result["trust_score"] == 73.06
    assert result["confidence"] == 90


def test_project_score_with_one_failed_dependency():
    dependencies = [
        {
            "trust_score": 80,
            "vulnerability_score": 100,
            "maintenance_score": 80,
            "maintenance_evidence_completeness": 100,
            "popularity_score": 60,
            "dependency_health_score": 90
        },
        {
            "risk": "unknown",
            "error": "Unable to retrieve package metadata."
        }
    ]

    result = calculate_project_score(dependencies)

    assert result["trust_score"] == 80
    assert result["confidence"] == 50


def test_project_score_with_no_successful_dependencies():
    dependencies = [
        {
            "risk": "unknown",
            "error": "Unable to retrieve package metadata."
        }
    ]

    result = calculate_project_score(dependencies)

    assert result["trust_score"] == 0
    assert result["confidence"] == 0
    assert result["risk"] == "unknown"


def test_project_score_with_empty_dependencies():
    result = calculate_project_score([])

    assert result["trust_score"] == 0
    assert result["confidence"] == 0
    assert result["risk"] == "unknown"

def test_project_score_with_partial_maintenance_evidence():
    dependencies = [
        {
            "trust_score": 80,
            "vulnerability_score": 100,
            "maintenance_score": 80,
            "maintenance_evidence_completeness": 30,
            "popularity_score": 60,
            "dependency_health_score": 90
        }
    ]

    result = calculate_project_score(dependencies)

    assert result["trust_score"] == 80
    assert result["confidence"] == 82


def test_project_score_with_no_maintenance_evidence():
    dependencies = [
        {
            "trust_score": 80,
            "vulnerability_score": 100,
            "maintenance_score": 80,
            "maintenance_evidence_completeness": 0,
            "popularity_score": 60,
            "dependency_health_score": 90
        }
    ]

    result = calculate_project_score(dependencies)

    assert result["trust_score"] == 80
    assert result["confidence"] == 75