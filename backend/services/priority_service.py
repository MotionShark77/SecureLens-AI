def calculate_remediation_priority(
    critical,
    high,
    moderate,
    low,
    trust_score,
    dependency_type,
    remediation_count
):
    if critical > 0:
        priority = "critical"
    elif high > 0:
        priority = "high"
    elif moderate > 0:
        priority = "moderate"
    elif low > 0:
        priority = "low"
    else:
        return {
            "priority_score": 0,
            "priority": "none",
            "remediation_available": False
        }

    severity_score = (
        critical * 35 +
        high * 20 +
        moderate * 8 +
        low * 3
    )

    severity_score = min(severity_score, 70)

    trust_score = trust_score if trust_score is not None else 50

    trust_penalty = (100 - trust_score) * 0.2

    production_bonus = (
        10 if dependency_type == "production" else 0
    )

    remediation_bonus = (
        5 if remediation_count > 0 else 0
    )

    priority_score = (
        severity_score +
        trust_penalty +
        production_bonus +
        remediation_bonus
    )

    priority_score = round(
        min(priority_score, 100),
        2
    )

    return {
        "priority_score": priority_score,
        "priority": priority,
        "remediation_available": remediation_count > 0
    }