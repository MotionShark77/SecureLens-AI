def calculate_project_score(dependencies):
    if not dependencies:
        return {
            "trust_score": 0,
            "risk": "unknown",
            "confidence": 0
        }

    scores = []

    for dependency in dependencies:
        score = dependency.get("trust_score")

        if score is not None:
            scores.append(score)

    if not scores:
        return {
            "trust_score": 0,
            "risk": "unknown",
            "confidence": 0
        }

    average_score = sum(scores) / len(scores)

    trust_score = round(average_score, 2)

    if trust_score >= 80:
        risk = "low"
    elif trust_score >= 60:
        risk = "moderate"
    elif trust_score >= 40:
        risk = "high"
    else:
        risk = "critical"

    total_dependencies = len(dependencies)

    confidence = min(
        95,
        60 + (total_dependencies * 5)
    )

    return {
        "trust_score": trust_score,
        "risk": risk,
        "confidence": confidence
    }