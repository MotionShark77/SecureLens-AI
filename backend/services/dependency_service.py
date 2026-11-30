import json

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


def parse_package_lock(text_content: str) -> dict:
    """Parse npm package-lock.json (v1, v2, or v3) into exact pinned dependencies."""
    try:
        lock_data = json.loads(text_content)
    except json.JSONDecodeError as exc:
        raise ValueError("Invalid JSON in package-lock.json") from exc

    if not isinstance(lock_data, dict):
        raise ValueError("package-lock.json must contain a JSON object")

    lockfile_version = lock_data.get("lockfileVersion")
    dependencies: dict[str, dict] = {}
    unresolved_dependencies: list[dict] = []

    if lockfile_version in (2, 3) or (
        lockfile_version is None and isinstance(lock_data.get("packages"), dict)
    ):
        packages = lock_data.get("packages")
        if not isinstance(packages, dict):
            raise ValueError(
                "package-lock.json v2/v3 must contain a 'packages' object"
            )

        root_pkg = packages.get("")
        if root_pkg is None:
            root_pkg = {}
        if not isinstance(root_pkg, dict):
            raise ValueError(
                "Invalid root package entry in package-lock.json"
            )

        project_name = root_pkg.get("name") or lock_data.get("name") or "Unnamed Project"
        if not isinstance(project_name, str):
            raise ValueError("Package name must be a string")

        prod_deps = root_pkg.get("dependencies") or {}
        dev_deps = root_pkg.get("devDependencies") or {}

        if not isinstance(prod_deps, dict):
            raise ValueError("dependencies must be a JSON object")
        if not isinstance(dev_deps, dict):
            raise ValueError("devDependencies must be a JSON object")

        legacy_deps = lock_data.get("dependencies")
        if not isinstance(legacy_deps, dict):
            legacy_deps = {}

        def _resolve_v2_v3(dep_map: dict, dep_type: str) -> None:
            for dep_name in dep_map:
                if not isinstance(dep_name, str):
                    raise ValueError("Dependency names must be strings")

                pkg_entry = packages.get(f"node_modules/{dep_name}")
                version = None
                if isinstance(pkg_entry, dict):
                    version = pkg_entry.get("version")

                if (not isinstance(version, str) or not version.strip()) and isinstance(
                    legacy_deps.get(dep_name), dict
                ):
                    version = legacy_deps[dep_name].get("version")

                if not isinstance(version, str) or not version.strip():
                    unresolved_dependencies.append({
                        "name": dep_name,
                        "reason": "Exact version not found in lockfile",
                    })
                    continue

                dependencies[dep_name] = {
                    "version": version.strip(),
                    "type": dep_type,
                    "is_lockfile": True,
                    "resolution_source": "lockfile",
                }

        _resolve_v2_v3(prod_deps, "production")
        _resolve_v2_v3(dev_deps, "development")

    elif lockfile_version == 1 or (
        lockfile_version is None and isinstance(lock_data.get("dependencies"), dict)
    ):
        deps = lock_data.get("dependencies")
        if not isinstance(deps, dict):
            raise ValueError(
                "package-lock.json v1 must contain a 'dependencies' object"
            )

        project_name = lock_data.get("name") or "Unnamed Project"
        if not isinstance(project_name, str):
            raise ValueError("Package name must be a string")

        for dep_name, dep_info in deps.items():
            if not isinstance(dep_name, str):
                raise ValueError("Dependency names must be strings")
            if not isinstance(dep_info, dict):
                raise ValueError(
                    f"Invalid dependency entry for '{dep_name}' in package-lock.json"
                )

            version = dep_info.get("version")
            if not isinstance(version, str) or not version.strip():
                unresolved_dependencies.append({
                    "name": dep_name,
                    "reason": "Exact version not found in lockfile",
                })
                continue

            dep_type = "development" if dep_info.get("dev") else "production"
            dependencies[dep_name] = {
                "version": version.strip(),
                "type": dep_type,
                "is_lockfile": True,
                "resolution_source": "lockfile",
            }

    else:
        raise ValueError(
            f"Unsupported package-lock.json lockfileVersion: {lockfile_version}"
        )

    return {
        "project_name": project_name,
        "ecosystem": "npm",
        "is_lockfile": True,
        "resolution_source": "lockfile",
        "dependencies": dependencies,
        "unresolved_dependencies": unresolved_dependencies,
    }