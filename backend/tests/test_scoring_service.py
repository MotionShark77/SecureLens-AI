from services.scoring_service import calculate_script_security_score
from services.scoring_service import calculate_dependency_health_score
from services.scoring_service import calculate_popularity_score
from services.scoring_service import calculate_trust_score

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

def test_popularity_score_with_downloads():
    assert calculate_popularity_score(1000) == 30.0


def test_popularity_score_with_zero_downloads():
    assert calculate_popularity_score(0) == 0


def test_popularity_score_with_negative_downloads():
    assert calculate_popularity_score(-1) == 0


def test_popularity_score_with_unavailable_downloads():
    assert calculate_popularity_score(None) is None

def test_trust_score_with_unavailable_popularity():
    result = calculate_trust_score(
        critical=0,
        high=0,
        moderate=0,
        low=0,
        has_repository=True,
        has_maintainers=True,
        maintenance_score=100,
        popularity_score=None,
        dependency_health_score=100
    )

    assert result["trust_score"] == 100
    assert result["popularity_score"] is None
    assert result["risk"] == "low"

def test_dependency_health_with_deep_graph():
    package = {
        "dependencies": {},
        "dependency_metadata_available": True,
        "graph_metrics": {
            "depth": 8,
            "width": 2,
            "has_cycle": False
        }
    }

    score = calculate_dependency_health_score(package)

    assert score < 100


def test_dependency_health_with_wide_graph():
    package = {
        "dependencies": {},
        "dependency_metadata_available": True,
        "graph_metrics": {
            "depth": 2,
            "width": 60,
            "has_cycle": False
        }
    }

    score = calculate_dependency_health_score(package)

    assert score < 100


def test_dependency_health_with_cyclic_graph():
    package = {
        "dependencies": {},
        "dependency_metadata_available": True,
        "graph_metrics": {
            "depth": 2,
            "width": 3,
            "has_cycle": True
        }
    }

    score = calculate_dependency_health_score(package)

    assert score < 100


def test_dependency_health_with_unresolved_dependencies():
    package = {
        "dependencies": {},
        "dependency_metadata_available": True,
        "unresolved_dependencies": [
            {"name": "missing-library"},
            {"name": "unknown-library"}
        ]
    }

    score = calculate_dependency_health_score(package)

    assert score < 100