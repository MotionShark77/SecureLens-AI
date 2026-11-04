import math
from datetime import datetime, timezone, timedelta

def calculate_maintenance_score(package):
    score = 0
    metadata = package.get("maintenance_metadata", {})

    repository = package.get("repository")
    maintainers = (
        package.get("maintainers")
        or package.get("developers")
        or []
    )

    if repository:
        score += 15

    if maintainers:
        score += 15

    time_data = package.get("time", {})
    releases = time_data.get("releases", [])

    valid_releases = []

    for release in releases:
        published_at = release.get("published_at")

        if not published_at:
            continue

        try:
            published_date = datetime.fromisoformat(
                published_at.replace("Z", "+00:00")
            )

            if published_date.tzinfo is None:
                published_date = published_date.replace(
                    tzinfo=timezone.utc
                )

            valid_releases.append(published_date)

        except (ValueError, TypeError):
            continue

    now = datetime.now(timezone.utc)

    if valid_releases:
        latest_release = max(valid_releases)
        days_since_release = (now - latest_release).days

        if days_since_release < 0:
            recency_score = 0
        elif days_since_release <= 30:
            recency_score = 40
        elif days_since_release <= 90:
            recency_score = 35
        elif days_since_release <= 180:
            recency_score = 25
        elif days_since_release <= 365:
            recency_score = 15
        elif days_since_release <= 730:
            recency_score = 5
        else:
            recency_score = 0

        score += recency_score

        twelve_months_ago = now - timedelta(days=365)

        recent_releases = [
            release_date
            for release_date in valid_releases
            if twelve_months_ago <= release_date <= now
        ]

        release_count = len(set(recent_releases))

        if release_count >= 6:
            score += 30
        elif release_count >= 4:
            score += 25
        elif release_count >= 2:
            score += 15
        elif release_count == 1:
            score += 5

    return min(score, 100)

def calculate_maintenance_evidence_completeness(package):
    metadata = package.get("maintenance_metadata", {})

    weights = {
        "repository_available": 15,
        "maintainers_available": 15,
        "release_history_available": 70
    }

    available_weight = sum(
        weight
        for field, weight in weights.items()
        if isinstance(metadata.get(field), bool)
    )

    return round(available_weight, 2)

def calculate_popularity_score(downloads):
    if downloads is None:
        return None

    if downloads <= 0:
        return 0

    score = math.log10(downloads) * 10

    return round(min(score, 100), 2)


def calculate_dependency_health_score(package):
    score = 100

    dependencies = package.get("dependencies", {})
    dependency_count = len(dependencies)

    if dependency_count > 50:
        score -= 30
    elif dependency_count > 20:
        score -= 20
    elif dependency_count > 10:
        score -= 10

    if package.get("deprecated"):
        score -= 50

    metadata_available = package.get("dependency_metadata_available")

    if metadata_available is False:
        score -= 5
    elif metadata_available is None and not dependencies:
        score -= 5

    graph_metrics = package.get("graph_metrics", {})

    depth = graph_metrics.get("depth", 0)
    width = graph_metrics.get("width", 0)

    if depth > 10:
        score -= 20
    elif depth > 5:
        score -= 10

    if width > 50:
        score -= 20
    elif width > 20:
        score -= 10

    if graph_metrics.get("has_cycle"):
        score -= 25

    unresolved_dependencies = package.get("unresolved_dependencies", [])
    score -= min(len(unresolved_dependencies) * 10, 30)

    return max(0, min(score, 100))

def calculate_vulnerability_score(
    critical,
    high,
    moderate,
    low
):
    penalty = (
        critical * 30 +
        high * 15 +
        moderate * 7 +
        low * 3
    )

    return max(0, min(100, 100 - penalty))


def calculate_trust_score(
    critical,
    high,
    moderate,
    low,
    has_repository,
    has_maintainers,
    maintenance_score=0,
    popularity_score=0,
    dependency_health_score=0
):
    vulnerability_score = calculate_vulnerability_score(
        critical,
        high,
        moderate,
        low
    )

    if not has_repository:
        maintenance_score = max(
            0,
            maintenance_score - 10
        )

    if not has_maintainers:
        maintenance_score = max(
            0,
            maintenance_score - 10
        )

    available_components = [
        (vulnerability_score, 0.40),
        (maintenance_score, 0.25),
        (popularity_score, 0.20),
        (dependency_health_score, 0.15)
    ]

    available_components = [
        (score, weight)
        for score, weight in available_components
        if score is not None
    ]

    total_weight = sum(
        weight for score, weight in available_components
    )

    if total_weight == 0:
        trust_score = 0
    else:
        trust_score = sum(
            score * weight
            for score, weight in available_components
        ) / total_weight

    trust_score = round(
        max(0, min(100, trust_score)),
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

    return {
        "trust_score": trust_score,
        "risk": risk,
        "vulnerability_score": vulnerability_score,
        "maintenance_score": maintenance_score,
        "popularity_score": popularity_score,
        "dependency_health_score": dependency_health_score
    }

def generate_explanation(
    critical,
    high,
    moderate,
    low,
    maintenance_score,
    popularity_score,
    dependency_health_score,
    downloads
):
    reasons = []

    total_vulnerabilities = (
        critical +
        high +
        moderate +
        low
    )

    if total_vulnerabilities > 0:
        reasons.append(
            f"{total_vulnerabilities} known vulnerabilities "
            "were detected."
        )

    if critical > 0:
        reasons.append(
            f"{critical} critical-severity vulnerability(s) "
            "significantly reduced the security score."
        )

    if high > 0:
        reasons.append(
            f"{high} high-severity vulnerability(s) "
            "reduced the security score."
        )

    if moderate > 0:
        reasons.append(
            f"{moderate} moderate-severity vulnerability(s) "
            "were detected."
        )

    if low > 0:
        reasons.append(
            f"{low} low-severity vulnerability(s) "
            "were detected."
        )

    if maintenance_score >= 80:
        reasons.append(
            "The package shows strong maintenance signals."
        )
    elif maintenance_score >= 50:
        reasons.append(
            "The package shows moderate maintenance signals."
        )
    else:
        reasons.append(
            "The package has limited maintenance signals."
        )

    if popularity_score is None:
        reasons.append("Download statistics are unavailable; popularity could not be assessed.")
    elif popularity_score >= 70:
        reasons.append(
            "The package has strong download activity."
        )
    elif popularity_score >= 30:
        reasons.append(
            "The package has moderate download activity."
        )
    else:
        reasons.append(
            "The package has relatively low download activity."
        )

    if dependency_health_score >= 80:
        reasons.append(
            "Dependency-health indicators are relatively strong."
        )
    elif dependency_health_score >= 50:
        reasons.append(
            "Dependency-health indicators are moderate."
        )
    else:
        reasons.append(
            "Dependency-health indicators require attention."
        )

    return reasons

def calculate_script_security_score(script_security):
    risk = script_security.get("risk", "none")

    if risk == "suspicious":
        return 30
    elif risk == "review":
        return 70
    else:
        return 100