def calculate_trust_score(
    critical,
    high,
    moderate,
    low,
    has_repository,
    has_maintainers
):
    score = 100

    vulnerability_penalty = (
        critical * 30 +
        high * 15 +
        moderate * 7 +
        low * 3
    )

    score -= vulnerability_penalty

    if not has_repository:
        score -= 10

    if not has_maintainers:
        score -= 10

    score = max(0, min(100, score))

    if score >= 80:
        risk = "low"
    elif score >= 60:
        risk = "moderate"
    elif score >= 40:
        risk = "high"
    else:
        risk = "critical"

    return {
        "trust_score": score,
        "risk": risk
    }