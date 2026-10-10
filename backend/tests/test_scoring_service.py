from services.scoring_service import calculate_script_security_score
from services.scoring_service import calculate_dependency_health_score


def test_script_security_score_none():
    result = calculate_script_security_score({
        "risk": "none"
    })

    assert result == 100


def test_script_security_score_review():
    result = calculate_script_security_score({
        "risk": "review"
    })

    assert result == 70


def test_script_security_score_suspicious():
    result = calculate_script_security_score({
        "risk": "suspicious"
    })

    assert result == 30

def test_dependency_health_with_empty_dependencies_available():
    package = {
        "dependencies": {},
        "dependency_metadata_available": True
    }

    score = calculate_dependency_health_score(package)

    assert score == 100


def test_dependency_health_with_missing_metadata():
    package = {
        "dependencies": {},
        "dependency_metadata_available": False
    }

    score = calculate_dependency_health_score(package)

    assert score == 95

def test_dependency_health_without_metadata_flag():
    package = {
        "dependencies": {}
    }

    score = calculate_dependency_health_score(package)

    assert score == 95