from services.npm_service import get_package_version
from services.vulnerability_service import get_vulnerabilities
from services.scoring_service import calculate_trust_score

async def scan_dependencies(dependencies):
    results = []

    for package_name, version in dependencies.items():

        # remove ^ and ~ from versions
        version = version.replace("^", "").replace("~", "")

        package = await get_package_version(
            package_name,
            version
        )

        if package is None:
            results.append({
                "name": package_name,
                "version": version,
                "risk": "unknown",
                "vulnerabilities": []
            })
            continue

        vulnerabilities = await get_vulnerabilities(
            package_name,
            version
        )

        critical = 0
        high = 0
        moderate = 0
        low = 0

        for vuln in vulnerabilities:
            severity = vuln.get("severity", "").lower()

            if severity == "critical":
                critical += 1
            elif severity == "high":
                high += 1
            elif severity in ["moderate", "medium"]:
                moderate += 1
            elif severity == "low":
                low += 1

        if critical > 0:
            risk = "critical"
        elif high > 0:
            risk = "high"
        elif moderate > 0:
            risk = "moderate"
        elif low > 0:
            risk = "low"
        else:
            risk = "safe"

        trust_score = calculate_trust_score(
            critical,
            high,
            moderate,
            low,
            bool(package.get("repository")),
            bool(package.get("maintainers"))
        )

        results.append({
            "name": package_name,
            "version": version,
            "risk": risk,
            "trust_score": trust_score["trust_score"],
            "trust_risk": trust_score["risk"],
            "total_vulnerabilities": len(vulnerabilities),
            "total_vulnerabilities": len(vulnerabilities),
            "critical": critical,
            "high": high,
            "moderate": moderate,
            "low": low,
            "vulnerabilities": vulnerabilities
        })

    return results