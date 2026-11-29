from services.scoring_service import calculate_script_security_score
from services.scoring_service import calculate_dependency_health_score
from services.scoring_service import calculate_popularity_score
from services.scoring_service import calculate_trust_score
from services.scoring_service import calculate_maintenance_score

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

from datetime import datetime, timezone, timedelta


def test_maintenance_score_with_recent_releases():
    now = datetime.now(timezone.utc)

    package = {
        "repository": "https://github.com/example/project",
        "maintainers": [{"name": "developer"}],
        "time": {
            "releases": [
                {
                    "version": "1.0.0",
                    "published_at": (
                        now - timedelta(days=10)
                    ).isoformat()
                },
                {
                    "version": "1.1.0",
                    "published_at": (
                        now - timedelta(days=30)
                    ).isoformat()
                },
                {
                    "version": "1.2.0",
                    "published_at": (
                        now - timedelta(days=60)
                    ).isoformat()
                },
                {
                    "version": "1.3.0",
                    "published_at": (
                        now - timedelta(days=90)
                    ).isoformat()
                },
                {
                    "version": "1.4.0",
                    "published_at": (
                        now - timedelta(days=120)
                    ).isoformat()
                },
                {
                    "version": "1.5.0",
                    "published_at": (
                        now - timedelta(days=150)
                    ).isoformat()
                }
            ]
        }
    }

    assert calculate_maintenance_score(package) == 100


def test_maintenance_score_with_stale_release():
    now = datetime.now(timezone.utc)

    package = {
        "repository": "https://github.com/example/project",
        "maintainers": [{"name": "developer"}],
        "time": {
            "releases": [
                {
                    "version": "1.0.0",
                    "published_at": (
                        now - timedelta(days=900)
                    ).isoformat()
                }
            ]
        }
    }

    assert calculate_maintenance_score(package) == 30


def test_maintenance_score_without_release_history():
    package = {
        "repository": "https://github.com/example/project",
        "maintainers": [{"name": "developer"}],
        "time": {
            "releases": []
        }
    }

    assert calculate_maintenance_score(package) == 30


def test_maintenance_score_without_repository_or_maintainers():
    package = {
        "repository": None,
        "maintainers": [],
        "time": {
            "releases": []
        }
    }

    assert calculate_maintenance_score(package) == 0


def test_maintenance_score_with_invalid_release_date():
    package = {
        "repository": "https://github.com/example/project",
        "maintainers": [{"name": "developer"}],
        "time": {
            "releases": [
                {
                    "version": "1.0.0",
                    "published_at": "invalid-date"
                }
            ]
        }
    }

    assert calculate_maintenance_score(package) == 30


def test_trust_score_weights_and_no_double_penalty():
    result = calculate_trust_score(
        critical=1,
        high=0,
        moderate=0,
        low=0,
        has_repository=False,
        has_maintainers=False,
        maintenance_score=80,
        popularity_score=50,
        dependency_health_score=60
    )

    assert result["vulnerability_score"] == 70
    assert result["maintenance_score"] == 80
    assert result["trust_score"] == 69.0
    assert result["risk"] == "moderate"
