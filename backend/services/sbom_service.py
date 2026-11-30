from datetime import datetime, timezone
import uuid


def _build_purl(ecosystem: str, name: str, version: str) -> str:
    """Build a Package URL (purl) for npm, PyPI, or Maven packages."""
    eco = (ecosystem or "").strip().lower()
    pkg_name = (name or "").strip()
    pkg_version = (version or "").strip()

    if eco == "maven":
        if ":" in pkg_name:
            group, artifact = pkg_name.split(":", 1)
            base = f"pkg:maven/{group}/{artifact}"
        else:
            base = f"pkg:maven/{pkg_name}"
    elif eco == "pypi":
        base = f"pkg:pypi/{pkg_name}"
    elif eco == "npm":
        base = f"pkg:npm/{pkg_name}"
    else:
        base = f"pkg:{eco or 'generic'}/{pkg_name}"

    if pkg_version:
        return f"{base}@{pkg_version}"
    return base


def _normalize_cyclonedx_severity(severity: str | None) -> str:
    """Normalize severity string to CycloneDX 1.5 rating severity values."""
    sev = str(severity or "unknown").strip().lower()
    if sev == "moderate":
        return "medium"
    if sev in {"critical", "high", "medium", "low", "info", "none", "unknown"}:
        return sev
    return "unknown"


def generate_cyclonedx_sbom(scan_result: dict) -> dict:
    """Convert a SecureLens AI project scan result into a CycloneDX 1.5 JSON SBOM."""
    project = scan_result.get("project") or {}
    project_ecosystem = str(project.get("ecosystem") or "").strip().lower()

    direct_deps = scan_result.get("dependencies") or []
    transitive_deps = (
        (scan_result.get("transitive_analysis") or {}).get("dependencies") or []
    )

    components = []
    seen_refs = set()
    vuln_map: dict[str, dict] = {}

    def _process_dependency(dep: dict, default_scope: str) -> None:
        name = str(dep.get("name") or "").strip()
        if not name:
            return

        ecosystem = str(dep.get("ecosystem") or project_ecosystem or "").strip().lower()
        version = str(dep.get("resolved_version") or dep.get("version") or "").strip()
        purl = _build_purl(ecosystem, name, version)
        bom_ref = purl

        if bom_ref not in seen_refs:
            seen_refs.add(bom_ref)

            trust_score = dep.get("trust_score")
            trust_score_val = "N/A" if trust_score is None else str(trust_score)
            risk_level = str(dep.get("risk") or dep.get("trust_risk") or "unknown")
            scope = str(dep.get("type") or default_scope)

            component = {
                "type": "library",
                "bom-ref": bom_ref,
                "name": name,
                "version": version,
                "purl": purl,
                "properties": [
                    {"name": "securelens:trust_score", "value": trust_score_val},
                    {"name": "securelens:risk_level", "value": risk_level},
                    {"name": "securelens:scope", "value": scope},
                ],
            }
            components.append(component)

        for vuln in dep.get("vulnerabilities") or []:
            vuln_id = vuln.get("id")
            if not vuln_id:
                continue

            severity = _normalize_cyclonedx_severity(vuln.get("severity"))

            if vuln_id not in vuln_map:
                entry = {
                    "id": vuln_id,
                    "ratings": [{"severity": severity}],
                    "affects": [{"ref": bom_ref}],
                }
                if vuln.get("summary"):
                    entry["description"] = vuln["summary"]
                vuln_map[vuln_id] = entry
            else:
                existing_refs = {a["ref"] for a in vuln_map[vuln_id]["affects"]}
                if bom_ref not in existing_refs:
                    vuln_map[vuln_id]["affects"].append({"ref": bom_ref})

    for dep in direct_deps:
        _process_dependency(dep, default_scope="direct")

    for dep in transitive_deps:
        _process_dependency(dep, default_scope="transitive")

    metadata: dict = {
        "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "tools": [
            {
                "name": "SecureLens AI",
                "version": "1.0.0",
            }
        ],
    }

    if project.get("name"):
        metadata["component"] = {
            "type": "application",
            "name": str(project["name"]),
        }

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": metadata,
        "components": components,
        "vulnerabilities": list(vuln_map.values()),
    }
