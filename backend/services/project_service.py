def calculate_project_score(dependencies):
    if not dependencies:
        return {
            "trust_score": 0,
            "risk": "unknown",
            "confidence": 0
        }

    successful_dependencies = [
        dependency
        for dependency in dependencies
        if dependency.get("trust_score") is not None
    ]

    if not successful_dependencies:
        return {
            "trust_score": 0,
            "risk": "unknown",
            "confidence": 0
        }

    scores = [
        dependency["trust_score"]
        for dependency in successful_dependencies
    ]

    trust_score = round(
        sum(scores) / len(scores),
        2
    )

    if trust_score >= 80:
        risk = "low"
    elif trust_score >= 60:
        risk = "moderate"
    elif trust_score >= 40:
        risk = "high"
    else:
        risk = "critical"

    total_dependencies = len(dependencies)
    successful_count = len(successful_dependencies)

    scan_coverage = successful_count / total_dependencies

    component_weights = {
        "vulnerability_score": 0.50,
        "maintenance_score": 0.25,
        "popularity_score": 0.10,
        "dependency_health_score": 0.15
    }

    evidence_scores = []

    for dependency in successful_dependencies:
        available_weight = sum(
            weight
            for field, weight in component_weights.items()
            if dependency.get(field) is not None
        )

        evidence_scores.append(available_weight)

    evidence_completeness = (
        sum(evidence_scores) / len(evidence_scores)
    )

    confidence = round(
        scan_coverage * evidence_completeness * 100
    )

    return {
        "trust_score": trust_score,
        "risk": risk,
        "confidence": confidence
    }
