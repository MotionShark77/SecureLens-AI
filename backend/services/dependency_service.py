from services.ecosystem_service import (
    get_package_version_for_ecosystem,
    get_downloads_for_ecosystem
)
from services.vulnerability_service import get_vulnerabilities
from services.scoring_service import (
    calculate_trust_score,
    calculate_maintenance_score,
    calculate_popularity_score,
    calculate_dependency_health_score,
    generate_explanation,
    calculate_script_security_score

)
from services.remediation_service import generate_remediation
from services.script_security_service import analyze_scripts

async def scan_dependencies(dependencies,ecosystem="npm"):
    results = []

    for package_name, version in dependencies.items():

        try:
            package, resolved_version = await get_package_version_for_ecosystem(
                ecosystem,
                package_name,
                version
            )
        except Exception:
            results.append({
                "name": package_name,
                "version": version,
                "risk": "unknown",
                "vulnerabilities": [],
                "error": "Unable to retrieve package metadata."
            })
            continue

        if package is None:
            results.append({
                "name": package_name,
                "version": version,
                "resolved_version": None,
                "risk": "unknown",
                "vulnerabilities": [],
                "error": "Package or version not found."
            })
            continue

        script_security = analyze_scripts(package)
        script_security_score = calculate_script_security_score(
            script_security
        )

        osv_ecosystem = {
            "npm": "npm",
            "pypi": "PyPI",
            "maven": "Maven"
        }.get(ecosystem.lower())

        if osv_ecosystem is None:
            results.append({
                "name": package_name,
                "version": version,
                "resolved_version": resolved_version,
                "risk": "unknown",
                "vulnerabilities": [],
                "error": "Unsupported ecosystem."
            })
            continue

        try:
            vulnerabilities = await get_vulnerabilities(
                package_name,
                resolved_version,
                ecosystem=osv_ecosystem
            )
        except Exception:
            results.append({
                "name": package_name,
                "version": version,
                "resolved_version": resolved_version,
                "risk": "unknown",
                "vulnerabilities": [],
                "error": "Unable to retrieve vulnerability information."
            })
            continue

        critical = 0
        high = 0
        moderate = 0
        low = 0
        unknown = 0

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
            else:
                unknown += 1

        if critical > 0:
            risk = "critical"
        elif high > 0:
            risk = "high"
        elif moderate > 0:
            risk = "moderate"
        elif low > 0:
            risk = "low"
        elif unknown > 0:
            risk = "unknown"
        else:
            risk = "safe"

        maintenance_score = calculate_maintenance_score(package)

        try:
            downloads = await get_downloads_for_ecosystem(
                ecosystem,
                package_name
            )
        except Exception:
            downloads = None

        popularity_score = calculate_popularity_score(
            downloads
        )

        dependency_health_score = calculate_dependency_health_score(
            package
        )

        trust_score = calculate_trust_score(
            critical,
            high,
            moderate,
            low,
            bool(package.get("repository")),
            bool(package.get("maintainers")),
            maintenance_score,
            popularity_score,
            dependency_health_score
        )

        explanation = generate_explanation(
            critical,
            high,
            moderate,
            low,
            trust_score["maintenance_score"],
            trust_score["popularity_score"],
            trust_score["dependency_health_score"],
            downloads
        )

        remediation = generate_remediation(
            vulnerabilities
        )

        results.append({
            "name": package_name,
            "version": version,
            "resolved_version": resolved_version,
            "risk": risk,
            "trust_score": trust_score["trust_score"],
            "trust_risk": trust_score["risk"],
            "vulnerability_score": trust_score["vulnerability_score"],
            "maintenance_score": trust_score["maintenance_score"],
            "popularity_score": trust_score["popularity_score"],
            "dependency_health_score": trust_score["dependency_health_score"],
            "downloads": downloads,
            "explanation": explanation,
            "remediation": remediation,
            "script_security": script_security,
            "script_security_score": script_security_score,
            "total_vulnerabilities": len(vulnerabilities),
            "critical": critical,
            "high": high,
            "moderate": moderate,
            "low": low,
            "unknown": unknown,
            "vulnerabilities": vulnerabilities
        })

    return results