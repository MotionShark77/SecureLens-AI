from fastapi import FastAPI,UploadFile,File, HTTPException
from fastapi.middleware.cors import CORSMiddleware
import asyncio
import json
import re
import defusedxml.ElementTree as ET
from defusedxml.common import DefusedXmlException
from services.npm_service import get_package,get_package_version
from services.security_service import analyze_package
from services.vulnerability_service import get_vulnerabilities
from services.dependency_service import (
    scan_dependencies,
    scan_dependencies_with_graph,
    scan_dependencies_with_existing_graph,
    parse_package_lock
)
from services.scoring_service import (
    calculate_dependency_health_score,
    calculate_trust_score
)
from services.project_service import calculate_project_score
from services.priority_service import calculate_remediation_priority
from services.sbom_service import generate_cyclonedx_sbom
from services.ecosystem_service import (
    get_package_for_ecosystem,
    get_package_version_for_ecosystem,
    detect_ecosystem_from_filename
)
from services.pypi_service import (
    get_package as get_pypi_package,
    get_package_version as get_pypi_package_version
)
from services.maven_service import _resolve_parent_dependencies
from services.dependency_graph_service import DependencyGraphResolver
from contextlib import asynccontextmanager
from services.database_service import get_cache_collection, close_database_connection

MAX_UPLOAD_SIZE = 2 * 1024 * 1024

@asynccontextmanager
async def lifespan(app: FastAPI):
    try:
        await get_cache_collection()
    except Exception:
        import logging
        logging.getLogger(__name__).warning(
            "MongoDB unavailable at startup; caching will be disabled until available.",
            exc_info=True
        )

    yield

    await close_database_connection()


app = FastAPI(lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.get("/")
def home():
    return {"message": "SecureLens AI Backend Running"}


@app.post("/export/sbom")
def export_sbom(scan_result: dict):
    return generate_cyclonedx_sbom(scan_result)


@app.get("/package/generic/{package_name:path}")
async def package_info(package_name: str):
    if ":" in package_name:
        try:
            package = await get_package_for_ecosystem(
                "maven",
                package_name
            )
        except ValueError as exc:
            raise HTTPException(
                status_code=400,
                detail=str(exc)
            )

        if package is None:
            raise HTTPException(
                status_code=404,
                detail="Maven package not found"
            )

        return {
            "name": package.get("name"),
            "ecosystem": "maven",
            "description": package.get("description"),
            "version": package.get("version"),
            "repository": package.get("repository"),
            "maintainers": package.get("maintainers", []),
            "developers": package.get("developers", []),
            "organization": package.get("organization")
        }

    package = await get_package(package_name)

    if package is None:
        raise HTTPException(
            status_code=404,
            detail="Package not found"
        )

    return {
        "name": package.get("name"),
        "description": package.get("description"),
        "version": package.get("dist-tags", {}).get("latest"),
        "repository": package.get("repository"),
        "maintainers": package.get("maintainers", [])
    }

@app.get("/package/{ecosystem}/{package_name:path}")
async def package_info_for_ecosystem(
    ecosystem: str,
    package_name: str
):
    ecosystem = ecosystem.lower()

    try:
        package = await get_package_for_ecosystem(
            ecosystem,
            package_name
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc)
        )

    if package is None:
        raise HTTPException(
            status_code=404,
            detail="Package not found"
        )

    if ecosystem == "npm":
        name = package.get("name")
        description = package.get("description")
        version = package.get("dist-tags", {}).get("latest")
        repository = package.get("repository")
        maintainers = package.get("maintainers", [])

    elif ecosystem == "pypi":
        info = package.get("info", {})
        project_urls = info.get("project_urls") or {}
        ownership = package.get("ownership") or {}

        name = info.get("name")
        description = info.get("summary")
        version = info.get("version")

        repository = (
            project_urls.get("Repository")
            or project_urls.get("Source")
            or project_urls.get("Source Code")
            or project_urls.get("Homepage")
        )

        maintainers = {
            "author": info.get("author"),
            "author_email": info.get("author_email"),
            "maintainer": info.get("maintainer"),
            "maintainer_email": info.get("maintainer_email"),
            "owners": ownership.get("roles", [])
        }

    else:
        name = package.get("name")
        description = package.get("description")
        version = package.get("version")
        repository = package.get("repository")
        maintainers = package.get("maintainers", [])
        developers = package.get("developers", [])
        organization = package.get("organization")

    response = {
        "name": name,
        "ecosystem": ecosystem,
        "description": description,
        "version": version,
        "repository": repository,
        "maintainers": maintainers
    }

    if ecosystem == "maven":
        response["developers"] = developers
        response["organization"] = organization

    return response


@app.get("/scan/generic/{package_name:path}")
async def scan_package(package_name: str):
    ecosystem = "maven" if ":" in package_name else "npm"

    try:
        package = await get_package_for_ecosystem(
            ecosystem,
            package_name
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc)
        )

    if package is None:
        raise HTTPException(
            status_code=404,
            detail="Package not found"
        )

    if ecosystem == "npm":
        version = package.get("dist-tags", {}).get("latest")
    else:
        version = package.get("version")

    if not version:
        raise HTTPException(
            status_code=404,
            detail="Package version could not be determined"
        )

    vulnerabilities = await get_vulnerabilities(
        package_name,
        version,
        ecosystem
    )

    result = analyze_package(package, version)

    if ecosystem == "maven":
        result["name"] = package.get("name")
        result["description"] = package.get("description")

    critical = sum(
        1 for vuln in vulnerabilities
        if vuln.get("severity", "").lower() == "critical"
    )

    high = sum(
        1 for vuln in vulnerabilities
        if vuln.get("severity", "").lower() == "high"
    )

    moderate = sum(
        1 for vuln in vulnerabilities
        if vuln.get("severity", "").lower() in ["moderate", "medium"]
    )

    low = sum(
        1 for vuln in vulnerabilities
        if vuln.get("severity", "").lower() == "low"
    )

    if critical:
        risk = "critical"
    elif high:
        risk = "high"
    elif moderate:
        risk = "moderate"
    elif low:
        risk = "low"
    else:
        risk = "safe"

    return {
        "package": {
            "name": result.get("name"),
            "ecosystem": ecosystem,
            "version": result.get("version"),
            "description": result.get("description")
        },
        "security": {
            "risk": risk,
            "total_vulnerabilities": len(vulnerabilities),
            "critical": critical,
            "high": high,
            "moderate": moderate,
            "low": low
        },
        "vulnerabilities": vulnerabilities
    }

@app.get("/scan/{package_name}/{version}")
async def scan_package_version(package_name: str, version: str):
    package, resolved_version = await get_package_version(
        package_name,
        version
    )

    if package is None:
        raise HTTPException(
            status_code=404,
            detail="Package version not found"
        )

    vulnerabilities = await get_vulnerabilities(
        package_name,
        resolved_version,
        "npm"
    )

    result = analyze_package(
        package,
        resolved_version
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

    total = len(vulnerabilities)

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

    return {
        "package": {
            "name": result.get("name"),
            "ecosystem": "npm",
            "version": result.get("version"),
            "description": result.get("description")
        },
        "security": {
            "risk": risk,
            "total_vulnerabilities": total,
            "critical": critical,
            "high": high,
            "moderate": moderate,
            "low": low
        },
        "vulnerabilities": vulnerabilities
    }

@app.get("/scan/ecosystem/{ecosystem}/{package_name:path}")
async def scan_package_for_ecosystem(
    ecosystem: str,
    package_name: str
):
    ecosystem = ecosystem.lower()

    if ecosystem not in {"npm", "pypi", "maven"}:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported ecosystem: {ecosystem}"
        )

    try:
        package = await get_package_for_ecosystem(
            ecosystem,
            package_name
        )

        if package is None:
            raise HTTPException(
                status_code=404,
                detail="Package not found"
            )

        if ecosystem == "npm":
            version = package.get("dist-tags", {}).get("latest")
            name = package.get("name")
            description = package.get("description")

        elif ecosystem == "pypi":
            info = package.get("info", {})
            version = info.get("version")
            name = info.get("name")
            description = info.get("summary")

        else:
            version = package.get("version")
            name = package.get("name")
            description = package.get("description")

        if not version:
            raise HTTPException(
                status_code=404,
                detail="Package version could not be determined"
            )

        results = await scan_dependencies(
            {package_name: version},
            ecosystem=ecosystem
        )

        if not results:
            raise HTTPException(
                status_code=404,
                detail="Package analysis failed"
            )

        result = results[0]

        if result.get("error"):
            raise HTTPException(
                status_code=502,
                detail=result["error"]
            )

        return {
            "package": {
                "name": name,
                "ecosystem": ecosystem,
                "version": result.get("resolved_version"),
                "description": description
            },
            "security": {
                "risk": result.get("risk"),
                "trust_risk": result.get("trust_risk"),
                "trust_score": result.get("trust_score"),
                "total_vulnerabilities": result.get(
                    "total_vulnerabilities", 0
                ),
                "critical": result.get("critical", 0),
                "high": result.get("high", 0),
                "moderate": result.get("moderate", 0),
                "low": result.get("low", 0),
                "unknown": result.get("unknown", 0)
            },
            "scores": {
                "vulnerability": result.get("vulnerability_score"),
                "maintenance": result.get("maintenance_score"),
                "popularity": result.get("popularity_score"),
                "dependency_health": result.get(
                    "dependency_health_score"
                )
            },
            "maintenance_evidence_completeness": result.get(
                "maintenance_evidence_completeness"
            ),
            "explanation": result.get("explanation", []),
            "remediation": result.get("remediation", []),
            "script_security": result.get("script_security"),
            "vulnerabilities": result.get("vulnerabilities", []),
            "ml_assessment": result.get("ml_assessment")
        }

    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(
            status_code=502,
            detail=f"Package analysis failed: {str(exc)}"
        )

@app.post("/scan-project")
async def scan_project(data: dict):
    ecosystem = data.get("ecosystem", "npm")

    if not isinstance(ecosystem, str):
        raise HTTPException(
            status_code=400,
            detail="Ecosystem must be a string"
        )

    ecosystem = ecosystem.lower()

    if ecosystem not in {"npm", "pypi", "maven"}:
        raise HTTPException(
            status_code=400,
            detail="Unsupported ecosystem"
        )

    dependencies = data.get("dependencies", {})

    if not isinstance(dependencies, dict):
        raise HTTPException(
            status_code=400,
            detail="Dependencies must be a JSON object"
        )

    if not dependencies:
        raise HTTPException(
            status_code=400,
            detail="No dependencies found"
        )

    results = await scan_dependencies(
        dependencies,
        ecosystem=ecosystem
    )

    critical = 0
    high = 0
    moderate = 0
    low = 0

    for package in results:
        critical += package.get("critical", 0)
        high += package.get("high", 0)
        moderate += package.get("moderate", 0)
        low += package.get("low", 0)

    total = critical + high + moderate + low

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

    return {
        "project": {
            "total_dependencies": len(results),
            "total_vulnerabilities": total,
            "risk": risk
        },
        "severity": {
            "critical": critical,
            "high": high,
            "moderate": moderate,
            "low": low
        },
        "dependencies": results
    }

@app.post("/upload-package")
async def upload_package(
    file: UploadFile = File(...),
    detail: bool = False
):
    filename = (file.filename or "").lower()
    basename = filename.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
    ecosystem = detect_ecosystem_from_filename(filename)

    if ecosystem is None:
        raise HTTPException(
            status_code=400,
            detail="Supported files: package.json, package-lock.json, requirements.txt, pom.xml"
        )

    content = await file.read(MAX_UPLOAD_SIZE + 1)

    if len(content) > MAX_UPLOAD_SIZE:
        raise HTTPException(
            status_code=413,
            detail="Uploaded file is too large. Maximum size is 2 MB."
        )

    try:
        text_content = content.decode("utf-8")
    except UnicodeDecodeError:
        raise HTTPException(
            status_code=400,
            detail="File must use UTF-8 encoding"
        )

    project_name = "Unnamed Project"
    all_dependencies = {}
    unresolved_dependencies = []
    is_lockfile = False

    if basename == "package-lock.json":
        is_lockfile = True
        try:
            lock_parsed = parse_package_lock(text_content)
        except ValueError as exc:
            raise HTTPException(
                status_code=400,
                detail=str(exc)
            )

        project_name = lock_parsed["project_name"]
        all_dependencies = lock_parsed["dependencies"]
        unresolved_dependencies = lock_parsed["unresolved_dependencies"]

    elif ecosystem == "npm":

        try:
            package_data = json.loads(text_content)
        except json.JSONDecodeError:
            raise HTTPException(
                status_code=400,
                detail="Invalid JSON file"
            )

        if not isinstance(package_data, dict):
            raise HTTPException(
                status_code=400,
                detail="package.json must contain a JSON object"
            )

        is_lockfile_payload = (
            "lockfileVersion" in package_data
            or (
                isinstance(package_data.get("packages"), dict)
                and (
                    "" in package_data["packages"]
                    or "name" in package_data
                )
            )
        )

        if is_lockfile_payload:
            is_lockfile = True
            try:
                lock_parsed = parse_package_lock(text_content)
            except ValueError as exc:
                raise HTTPException(
                    status_code=400,
                    detail=str(exc)
                )

            project_name = lock_parsed["project_name"]
            all_dependencies = lock_parsed["dependencies"]
            unresolved_dependencies = lock_parsed["unresolved_dependencies"]
        else:
            project_name = package_data.get(
                "name",
                "Unnamed Project"
            )

            if not isinstance(project_name, str):
                raise HTTPException(
                    status_code=400,
                    detail="Package name must be a string"
                )

            dependencies = package_data.get(
                "dependencies",
                {}
            )
            dev_dependencies = package_data.get(
                "devDependencies",
                {}
            )

            if not isinstance(dependencies, dict):
                raise HTTPException(
                    status_code=400,
                    detail="dependencies must be a JSON object"
                )

            if not isinstance(dev_dependencies, dict):
                raise HTTPException(
                    status_code=400,
                    detail="devDependencies must be a JSON object"
                )

            for dependency_name, version in {
                **dependencies,
                **dev_dependencies
            }.items():
                if not isinstance(dependency_name, str):
                    raise HTTPException(
                        status_code=400,
                        detail="Dependency names must be strings"
                    )

                if not isinstance(version, str):
                    raise HTTPException(
                        status_code=400,
                        detail="Dependency versions must be strings"
                    )

            for name, version in dependencies.items():
                all_dependencies[name] = {
                    "version": version,
                    "type": "production"
                }

            for name, version in dev_dependencies.items():
                all_dependencies[name] = {
                    "version": version,
                    "type": "development"
                }

    elif ecosystem == "pypi":

        for line in text_content.splitlines():
            line = line.strip()

            if not line or line.startswith("#"):
                continue

            if line.startswith(("-r ", "--requirement ")):
                raise HTTPException(
                    status_code=400,
                    detail="Nested requirements files are not supported"
                )

            if line.startswith(("-e ", "--editable ")):
                raise HTTPException(
                    status_code=400,
                    detail="Editable requirements are not supported"
                )

            if line.startswith("-"):
                raise HTTPException(
                    status_code=400,
                    detail="Requirements file contains an unsupported option"
                )

            match = re.match(
                r"^([A-Za-z0-9][A-Za-z0-9._-]*)"
                r"(?:\[([A-Za-z0-9_,.-]+)\])?"
                r"(?:\s*(===|==|~=|!=|<=|>=|<|>)\s*([^\s;]+))?"
                r"(?:\s*;.*)?$",
                line,
            )

            if not match or line.rstrip().endswith(("===", "==", "~=", "!=", "<=", ">=", "<", ">")):
                raise HTTPException(
                    status_code=400,
                    detail=f"Invalid requirement: {line}",
                )

            name = match.group(1)
            operator = match.group(3)
            version = match.group(4)

            if operator and version:
                version_spec = f"{operator}{version}"
            else:
                version_spec = "latest"

            all_dependencies[name] = {
                "version": version_spec,
                "type": "production"
            }

    else:
        ecosystem = "maven"

        try:
            root = ET.fromstring(text_content)
        except (ET.ParseError, DefusedXmlException):
            raise HTTPException(
                status_code=400,
                detail="Invalid Maven POM XML"
            )

        namespace = ""

        if root.tag.startswith("{"):
            namespace = root.tag.split("}")[0] + "}"

        project_name = (
            root.findtext(f"{namespace}name")
            or root.findtext(f"{namespace}artifactId")
            or "Unnamed Project"
        )

                # Read project properties.
        properties = {}

        properties_element = root.find(
            f"{namespace}properties"
        )

        if properties_element is not None:
            for prop in properties_element:
                if prop.text:
                    property_name = prop.tag.split("}")[-1]
                    properties[property_name] = prop.text.strip()

        # Read basic project coordinates.
        project_group = root.findtext(
            f"{namespace}groupId"
        )
        project_artifact = root.findtext(
            f"{namespace}artifactId"
        )
        project_version = root.findtext(
            f"{namespace}version"
        )

        parent = root.find(
            f"{namespace}parent"
        )

        if parent is not None:
            parent_group = parent.findtext(
                f"{namespace}groupId"
            )
            parent_version = parent.findtext(
                f"{namespace}version"
            )

            if not project_group:
                project_group = parent_group

            if not project_version:
                project_version = parent_version

        if project_group:
            properties["project.groupId"] = project_group
            properties["pom.groupId"] = project_group

        if project_artifact:
            properties["project.artifactId"] = project_artifact
            properties["pom.artifactId"] = project_artifact

        if project_version:
            properties["project.version"] = project_version
            properties["pom.version"] = project_version

        # Resolve local property references.
        def resolve_pom_property(value):
            if not value:
                return None

            for _ in range(10):
                updated = re.sub(
                    r"\$\{([^}]+)\}",
                    lambda match: properties.get(
                        match.group(1),
                        match.group(0)
                    ),
                    value
                )

                if updated == value:
                    break

                value = updated

            if "${" in value:
                return None

            return value.strip()

        # Read versions declared in dependencyManagement.
        managed_versions = {}

        # First, inherit managed versions from the parent POM.
        parent_dependencies = await _resolve_parent_dependencies(
            text_content
        )

        for package_name, version in parent_dependencies.items():
            group_id, artifact_id = package_name.split(":", 1)

            managed_versions[(group_id, artifact_id)] = version

        # Then apply dependencyManagement declared in this POM.
        # Child declarations take precedence over inherited versions.
        management_element = root.find(
            f"{namespace}dependencyManagement/"
            f"{namespace}dependencies"
        )

        if management_element is not None:
            for dependency in management_element.findall(
                f"{namespace}dependency"
            ):
                group_id = dependency.findtext(
                    f"{namespace}groupId"
                )
                artifact_id = dependency.findtext(
                    f"{namespace}artifactId"
                )
                version = dependency.findtext(
                    f"{namespace}version"
                )

                if not group_id or not artifact_id or not version:
                    continue

                version = resolve_pom_property(version)

                if version:
                    managed_versions[
                        (group_id.strip(), artifact_id.strip())
                    ] = version

        # Parse direct dependencies.
        dependencies_element = root.find(
            f"{namespace}dependencies"
        )

        if dependencies_element is not None:
            for dependency in dependencies_element.findall(
                f"{namespace}dependency"
            ):
                group_id = dependency.findtext(
                    f"{namespace}groupId"
                )
                artifact_id = dependency.findtext(
                    f"{namespace}artifactId"
                )
                version = dependency.findtext(
                    f"{namespace}version"
                )
                scope = dependency.findtext(
                    f"{namespace}scope",
                    default="compile"
                )

                if not group_id or not artifact_id:
                    continue

                group_id = group_id.strip()
                artifact_id = artifact_id.strip()
                scope = (scope or "compile").strip()

                if scope in {
                    "test",
                    "provided",
                    "system",
                    "import"
                }:
                    continue

                if version:
                    version = resolve_pom_property(version)
                else:
                    version = managed_versions.get(
                        (group_id, artifact_id)
                    )

                package_name = f"{group_id}:{artifact_id}"

                if not version:
                    unresolved_dependencies.append({
                        "name": package_name,
                        "reason": "Version could not be resolved"
                    })
                    continue

                all_dependencies[package_name] = {
                    "version": version,
                    "type": "production"
                }

    if not all_dependencies and not unresolved_dependencies:
        raise HTTPException(
            status_code=400,
            detail="No supported dependencies found in the uploaded file"
        )

    dependency_versions = {
        name: info["version"]
        for name, info in all_dependencies.items()
    }

    # Preserve the existing scanner call so current integrations and tests
    # that mock scan_dependencies continue to work.

    graph_resolver = DependencyGraphResolver(
        max_depth=5,
        max_nodes=200
    )

    try:
        dependency_graph = await graph_resolver.build(
            dependency_versions,
            ecosystem=ecosystem
        )
    except Exception:
        dependency_graph = {
            "roots": [],
            "nodes": {},
            "unresolved": [],
            "metrics": {}
        }

    results = await scan_dependencies(
        dependency_versions,
        ecosystem=ecosystem
    )

    graph_nodes = dependency_graph.get("nodes", {})
    graph_metrics = dependency_graph.get("metrics", {})
    graph_unresolved = dependency_graph.get("unresolved", [])

    for result in results:
        if "dependency_health_score" not in result:
            continue

        package_name = str(result.get("name", "")).strip().lower()
        resolved_version = str(
            result.get("resolved_version") or result.get("version") or ""
        )

        matching_roots = [
            root_id
            for root_id, node in graph_nodes.items()
            if str(node.get("name", "")).strip().lower() == package_name
            and str(node.get("version", "")) == resolved_version
            and root_id in graph_metrics
        ]

        if not matching_roots:
            continue

        root_id = matching_roots[0]
        metrics = graph_metrics[root_id]
        reachable_nodes = set(metrics.get("bfs", []))
        reachable_names = {
            str(graph_nodes[node_id].get("name", "")).strip().lower()
            for node_id in reachable_nodes
            if node_id in graph_nodes
        }

        package_metadata = {
            "dependency_metadata_available": True,
            "dependencies": {},
            "graph_metrics": metrics,
            "unresolved_dependencies": [
                item
                for item in graph_unresolved
                if str(item.get("name", "")).strip().lower() in reachable_names
            ]
        }

        old_health = result["dependency_health_score"]
        graph_health = calculate_dependency_health_score(package_metadata)
        graph_penalty = 100 - graph_health

        result["dependency_health_score"] = max(
            0, min(100, old_health - graph_penalty)
        )

        trust_result = calculate_trust_score(
            result.get("critical", 0),
            result.get("high", 0),
            result.get("moderate", 0),
            result.get("low", 0),
            bool(result.get("has_repository", False)),
            bool(result.get("has_maintainers", False)),
            result.get("maintenance_score", 0),
            result.get("popularity_score", 0),
            result["dependency_health_score"]
        )

        result["trust_score"] = trust_result["trust_score"]
        result["trust_risk"] = trust_result["risk"]

    # Identify direct package/version pairs already scanned above.
    scanned_direct = {
        (
            ecosystem,
            str(result.get("name", "")).strip().lower(),
            str(
                result.get("resolved_version")
                or result.get("version")
                or ""
            ).strip()
        )
        for result in results
    }

    transitive_dependencies = []
    transitive_counts = {
        "critical": 0,
        "high": 0,
        "moderate": 0,
        "low": 0,
        "unknown": 0
    }
    seen_nodes = set(scanned_direct)
    osv_ecosystem = {
        "npm": "npm",
        "pypi": "PyPI",
        "maven": "Maven"
    }.get(ecosystem)

    if osv_ecosystem:
        transitive_targets = []
        for node_id, node in dependency_graph.get("nodes", {}).items():
            package_name = node.get("name")
            package_version = node.get("version")
            node_ecosystem = str(
                node.get("ecosystem", ecosystem)
            ).lower()

            if not package_name or not package_version:
                continue

            scan_key = (
                node_ecosystem,
                str(package_name).strip().lower(),
                str(package_version)
            )

            # Do not scan direct dependencies again, or scan a shared
            # transitive package/version more than once.
            if scan_key in seen_nodes:
                continue
            seen_nodes.add(scan_key)

            node_osv_ecosystem = {
                "npm": "npm",
                "pypi": "PyPI",
                "maven": "Maven"
            }.get(node_ecosystem)

            if not node_osv_ecosystem:
                continue

            transitive_targets.append((
                node_id,
                package_name,
                package_version,
                node_ecosystem,
                node_osv_ecosystem
            ))

        semaphore = asyncio.Semaphore(10)

        async def _scan_transitive_target(target):
            (
                node_id,
                package_name,
                package_version,
                node_ecosystem,
                node_osv_ecosystem
            ) = target

            try:
                async with semaphore:
                    vulnerabilities = await get_vulnerabilities(
                        package_name,
                        package_version,
                        ecosystem=node_osv_ecosystem
                    )
            except Exception:
                return ({
                    "name": package_name,
                    "version": package_version,
                    "ecosystem": node_ecosystem,
                    "node_id": node_id,
                    "risk": "unknown",
                    "total_vulnerabilities": 0,
                    "critical": 0,
                    "high": 0,
                    "moderate": 0,
                    "low": 0,
                    "unknown": 0,
                    "vulnerabilities": [],
                    "error": "Unable to retrieve vulnerability information."
                }, None)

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

            if counts["critical"]:
                node_risk = "critical"
            elif counts["high"]:
                node_risk = "high"
            elif counts["moderate"]:
                node_risk = "moderate"
            elif counts["low"]:
                node_risk = "low"
            elif counts["unknown"]:
                node_risk = "unknown"
            else:
                node_risk = "safe"

            return ({
                "name": package_name,
                "version": package_version,
                "ecosystem": node_ecosystem,
                "node_id": node_id,
                "risk": node_risk,
                "total_vulnerabilities": len(vulnerabilities),
                **counts,
                "vulnerabilities": vulnerabilities
            }, counts)

        if transitive_targets:
            scan_results = await asyncio.gather(
                *(_scan_transitive_target(target) for target in transitive_targets)
            )
            for item, counts in scan_results:
                transitive_dependencies.append(item)
                if counts:
                    for severity, count in counts.items():
                        transitive_counts[severity] += count

    for result in results:
        result["type"] = all_dependencies[
            result["name"]
        ]["type"]

        priority = calculate_remediation_priority(
            result.get("critical", 0),
            result.get("high", 0),
            result.get("moderate", 0),
            result.get("low", 0),
            result.get("trust_score"),
            result["type"],
            len(result.get("remediation", []))
        )

        result["priority_score"] = priority["priority_score"]
        result["priority"] = priority["priority"]
        result["remediation_available"] = priority[
            "remediation_available"
        ]

    # Keep direct and transitive counts separate, then combine them for
    # the overall project security risk. Transitive nodes are deduplicated
    # by ecosystem, package name, and version before this point.
    direct_severity = {
        "critical": sum(package.get("critical", 0) for package in results),
        "high": sum(package.get("high", 0) for package in results),
        "moderate": sum(package.get("moderate", 0) for package in results),
        "low": sum(package.get("low", 0) for package in results),
        "unknown": sum(package.get("unknown", 0) for package in results)
    }

    direct_total = sum(
        package.get("total_vulnerabilities", 0)
        for package in results
    )

    transitive_total = sum(
        item.get("total_vulnerabilities", 0)
        for item in transitive_dependencies
    )

    project_severity = {
        severity: direct_severity[severity] + transitive_counts[severity]
        for severity in ("critical", "high", "moderate", "low", "unknown")
    }

    total = direct_total + transitive_total

    if project_severity["critical"]:
        risk = "critical"
    elif project_severity["high"]:
        risk = "high"
    elif project_severity["moderate"]:
        risk = "moderate"
    elif project_severity["low"]:
        risk = "low"
    elif project_severity["unknown"]:
        risk = "unknown"
    else:
        risk = "safe"

    # The existing project score averages direct dependency trust scores.
    # Transitive findings affect the overall risk and vulnerability totals;
    # do not fabricate trust scores for transitive packages without the
    # same metadata-based scoring evidence.
    project_score = calculate_project_score(results)

    response = {
        "project": {
            "name": project_name,
            "ecosystem": ecosystem,
            "total_dependencies": len(results),
            "total_vulnerabilities": total,
            "direct_vulnerabilities": direct_total,
            "transitive_vulnerabilities": transitive_total,
            "risk": risk,
            "trust_score": project_score["trust_score"],
            "confidence": project_score["confidence"]
        },
        "severity": project_severity,
        "direct_severity": direct_severity,
        "dependency_graph": dependency_graph,
        "unresolved_dependencies": unresolved_dependencies,
        "transitive_analysis": {
            "scanned_dependencies": len(transitive_dependencies),
            "total_vulnerabilities": sum(
                item.get("total_vulnerabilities", 0)
                for item in transitive_dependencies
            ),
            "severity": transitive_counts,
            "dependencies": transitive_dependencies
        }
    }

    if is_lockfile:
        response["project"]["is_lockfile"] = True
        response["project"]["resolution_source"] = "lockfile"

    if detail:
        response["dependencies"] = results
    else:
        response["dependencies"] = [
            {
                "name": package["name"],
                "version": package["version"],
                "type": package["type"],
                "risk": package["risk"],
                "total_vulnerabilities": package.get(
                    "total_vulnerabilities",
                    0
                )
            }
            for package in results
        ]

    return response