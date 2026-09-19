def generate_remediation(vulnerabilities):
    recommendations = []

    for vulnerability in vulnerabilities:
        fixed_version = vulnerability.get("fixed_version")

        if fixed_version:
            recommendations.append({
                "vulnerability_id": vulnerability.get(
                    "id",
                    "Unknown"
                ),
                "severity": vulnerability.get(
                    "severity",
                    "unknown"
                ),
                "action": (
                    f"Update to version {fixed_version} "
                    "or a compatible newer version."
                ),
                "fixed_version": fixed_version
            })
        else:
            recommendations.append({
                "vulnerability_id": vulnerability.get(
                    "id",
                    "Unknown"
                ),
                "severity": vulnerability.get(
                    "severity",
                    "unknown"
                ),
                "action": (
                    "No fixed version is currently "
                    "provided by the vulnerability data."
                ),
                "fixed_version": None
            })

    return recommendations