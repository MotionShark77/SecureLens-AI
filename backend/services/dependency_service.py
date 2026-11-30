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
    calculate_script_security_score,
    calculate_maintenance_evidence_completeness,
)
from services.remediation_service import generate_remediation
from services.script_security_service import analyze_scripts
from services.dependency_graph_service import DependencyGraphResolver
from services.ml_service import predict_package_risk


def _get_osv_ecosystem(ecosystem):
    return {
        "npm": "npm",
        "pypi": "PyPI",
        "maven": "Maven"
    }.get(ecosystem.lower())


def _count_severities(vulnerabilities):
    counts = {
        "critical": 0,
        "high": 0,
        "moderate": 0,
        "low": 0,
        "unknown": 0
    }

    for vulnerability in vulnerabilities:
        severity = str(
            vulnerability.get("severity", "")
        ).lower()

        if severity == "critical":
            counts["critical"] += 1
        elif severity == "high":
            counts["high"] += 1
        elif severity in ("moderate", "medium"):
            counts["moderate"] += 1
        elif severity == "low":
            counts["low"] += 1
        else:
            counts["unknown"] += 1

    return counts


def _get_risk(counts):
    for severity in ("critical", "high", "moderate", "low"):
        if counts[severity] > 0:
            return severity

    if counts["unknown"] > 0:
        return "unknown"

    return "safe"


async def _scan_direct_dependencies(
    dependencies,
    ecosystem="npm",
    graph_metrics_by_root=None,
    graph_nodes=None,
    graph_unresolved=None
):
    results = []
    osv_ecosystem = _get_osv_ecosystem(ecosystem)
    graph_metrics_by_root = graph_metrics_by_root or {}
    graph_nodes = graph_nodes or {}
    graph_unresolved = graph_unresolved or []

    for package_name, version in dependencies.items():
        try:
            package, resolved_version = (
                await get_package_version_for_ecosystem(
                    ecosystem,
                    package_name,
                    version
                )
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

        if package is None or resolved_version is None:
            results.append({
                "name": package_name,
                "version": version,
                "resolved_version": resolved_version,
                "risk": "unknown",
                "vulnerabilities": [],
                "error": "Package or version not found."
            })
            continue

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

        script_security = analyze_scripts(package)
        script_security_score = calculate_script_security_score(
            script_security
        )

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

        counts = _count_severities(vulnerabilities)
        risk = _get_risk(counts)

        maintenance_score = calculate_maintenance_score(package)
        maintenance_evidence_completeness = (
            calculate_maintenance_evidence_completeness(package)
        )

        try:
            downloads = await get_downloads_for_ecosystem(
                ecosystem,
                package_name
            )
        except Exception:
            downloads = None

        popularity_score = calculate_popularity_score(downloads)

        matching_roots = [
            root_id
            for root_id, node in graph_nodes.items()
            if str(node.get("name", "")).strip().lower()
            == str(package_name).strip().lower()
            and str(node.get("version", ""))
            == str(resolved_version)
            and root_id in graph_metrics_by_root
        ]

        graph_metrics = (
            graph_metrics_by_root.get(matching_roots[0], {})
            if matching_roots
            else {}
        )

        reachable_nodes = set(graph_metrics.get("bfs", []))
        reachable_names = {
            str(graph_nodes[node_id].get("name", "")).strip().lower()
            for node_id in reachable_nodes
            if node_id in graph_nodes
        }

        package_metadata = {
            **package,
            "graph_metrics": graph_metrics,
            "unresolved_dependencies": [
                item
                for item in graph_unresolved
                if str(item.get("name", "")).strip().lower()
                in reachable_names
            ]
        }

        dependency_health_score = calculate_dependency_health_score(
            package_metadata
        )

        has_maintainers = bool(
            package.get("maintainers")
            or package.get("developers")
        )

        trust_score = calculate_trust_score(
            counts["critical"],
            counts["high"],
            counts["moderate"],
            counts["low"],
            bool(package.get("repository")),
            has_maintainers,
            maintenance_score,
            popularity_score,
            dependency_health_score
        )

        explanation = generate_explanation(
            counts["critical"],
            counts["high"],
            counts["moderate"],
            counts["low"],
            trust_score["maintenance_score"],
            trust_score["popularity_score"],
            trust_score["dependency_health_score"],
            downloads
        )

        remediation = generate_remediation(vulnerabilities)

        package_result = {
            "name": package_name,
            "version": version,
            "resolved_version": resolved_version,
            "has_repository": bool(package.get("repository")),
            "has_maintainers": has_maintainers,
            "risk": risk,
            "trust_score": trust_score["trust_score"],
            "trust_risk": trust_score["risk"],
            "vulnerability_score": trust_score["vulnerability_score"],
            "maintenance_score": trust_score["maintenance_score"],
            "maintenance_evidence_completeness": (
                maintenance_evidence_completeness
            ),
            "popularity_score": trust_score["popularity_score"],
            "dependency_health_score": trust_score[
                "dependency_health_score"
            ],
            "downloads": downloads,
            "explanation": explanation,
            "remediation": remediation,
            "script_security": script_security,
            "script_security_score": script_security_score,
            "total_vulnerabilities": len(vulnerabilities),
            **counts,
            "vulnerabilities": vulnerabilities
        }
        package_result["ml_assessment"] = predict_package_risk(package_result)
        results.append(package_result)

    return results


async def scan_dependencies(dependencies, ecosystem="npm"):
    return await _scan_direct_dependencies(
        dependencies,
        ecosystem=ecosystem
    )

async def scan_dependencies_with_existing_graph(
    dependencies,
    dependency_graph,
    ecosystem="npm"
):
    return await _scan_direct_dependencies(
        dependencies,
        ecosystem=ecosystem,
        graph_metrics_by_root=dependency_graph.get("metrics", {}),
        graph_nodes=dependency_graph.get("nodes", {}),
        graph_unresolved=dependency_graph.get("unresolved", [])
    )

async def scan_dependencies_with_graph(dependencies, ecosystem="npm"):
    ecosystem = ecosystem.lower()

    graph_resolver = DependencyGraphResolver(
        max_depth=5,
        max_nodes=200
    )

    try:
        dependency_graph = await graph_resolver.build(
            dependencies,
            ecosystem=ecosystem
        )
    except Exception:
        dependency_graph = {
            "roots": [],
            "nodes": {},
            "unresolved": [],
            "metrics": {}
        }

    direct_results = await _scan_direct_dependencies(
        dependencies,
        ecosystem=ecosystem,
        graph_metrics_by_root=dependency_graph.get("metrics", {}),
        graph_nodes=dependency_graph.get("nodes", {}),
        graph_unresolved=dependency_graph.get("unresolved", [])
    )

    direct_keys = {
        (
            ecosystem,
            str(result.get("name", "")).lower(),
            str(result.get("resolved_version", ""))
        )
        for result in direct_results
    }

    transitive_results = []
    scanned_keys = set(direct_keys)
    nodes = dependency_graph.get("nodes", {})
    osv_ecosystem = _get_osv_ecosystem(ecosystem)

    if osv_ecosystem:
        for node_id, node in nodes.items():
            package_name = node.get("name")
            version = node.get("version")
            node_ecosystem = str(
                node.get("ecosystem", ecosystem)
            ).lower()

            if not package_name or not version:
                continue

            scan_key = (
                node_ecosystem,
                str(package_name).lower(),
                str(version)
            )

            if scan_key in scanned_keys:
                continue

            scanned_keys.add(scan_key)

            try:
                vulnerabilities = await get_vulnerabilities(
                    package_name,
                    version,
                    ecosystem=osv_ecosystem
                )
            except Exception:
                transitive_results.append({
                    "name": package_name,
                    "version": version,
                    "ecosystem": node_ecosystem,
                    "node_id": node_id,
                    "risk": "unknown",
                    "vulnerabilities": [],
                    "error": "Unable to retrieve vulnerability information."
                })
                continue

            counts = _count_severities(vulnerabilities)

            transitive_results.append({
                "name": package_name,
                "version": version,
                "ecosystem": node_ecosystem,
                "node_id": node_id,
                "risk": _get_risk(counts),
                "total_vulnerabilities": len(vulnerabilities),
                **counts,
                "vulnerabilities": vulnerabilities
            })

    transitive_counts = {
        "critical": 0,
        "high": 0,
        "moderate": 0,
        "low": 0,
        "unknown": 0
    }

    for result in transitive_results:
        for severity in transitive_counts:
            transitive_counts[severity] += result.get(severity, 0)

    return {
        "dependencies": direct_results,
        "dependency_graph": dependency_graph,
        "transitive_analysis": {
            "scanned_dependencies": len(transitive_results),
            "total_vulnerabilities": sum(
                result.get("total_vulnerabilities", 0)
                for result in transitive_results
            ),
            "severity": transitive_counts,
            "dependencies": transitive_results
        }
    }