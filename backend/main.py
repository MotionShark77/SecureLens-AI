from fastapi import FastAPI,UploadFile,File, HTTPException
from fastapi.middleware.cors import CORSMiddleware
import json
from services.npm_service import get_package,get_package_version
from services.security_service import analyze_package
from services.vulnerability_service import get_vulnerabilities
from services.dependency_service import scan_dependencies
from services.project_service import calculate_project_score
from services.priority_service import calculate_remediation_priority
from services.ecosystem_service import (get_package_for_ecosystem,get_package_version_for_ecosystem)
from services.pypi_service import (
    get_package as get_pypi_package,
    get_package_version as get_pypi_package_version
)

MAX_UPLOAD_SIZE = 2 * 1024 * 1024

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.get("/")
def home():
    return {"message": "SecureLens AI Backend Running"}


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

    version = package.get("version")

    if ecosystem == "npm":
        version = package.get("dist-tags", {}).get("latest")
    elif ecosystem == "pypi":
        version = package.get("info", {}).get("version")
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
    if ecosystem == "pypi":
        info = package.get("info", {})
        result["name"] = info.get("name")
        result["description"] = info.get("summary")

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
            "ecosystem": ecosystem,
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



@app.post("/scan-project")
async def scan_project(data: dict):

    dependencies = data.get("dependencies", {})

    if not dependencies:
        return {
            "error": "No dependencies found"
        }

    results = await scan_dependencies(dependencies)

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
    if not file.filename.lower().endswith(".json"):
        raise HTTPException(
            status_code=400,
            detail="Please upload a JSON file"
        )
    content = await file.read(MAX_UPLOAD_SIZE + 1)

    if len(content) > MAX_UPLOAD_SIZE:
        raise HTTPException(
            status_code=413,
            detail="Uploaded file is too large. Maximum size is 2 MB."
        )

    try:
        package_data = json.loads(content)
    except json.JSONDecodeError:
        raise HTTPException(
            status_code=400,
            detail="Invalid JSON file"
        )

    dependencies = package_data.get("dependencies", {})
    dev_dependencies = package_data.get("devDependencies", {})

    if not isinstance(package_data, dict):
        raise HTTPException(
            status_code=400,
            detail="package.json must contain a JSON object"
        )

    package_name = package_data.get("name")

    if package_name is not None and not isinstance(package_name, str):
        raise HTTPException(
            status_code=400,
            detail="Package name must be a string"
        )

    dependencies = package_data.get("dependencies", {})
    dev_dependencies = package_data.get("devDependencies", {})

    if not isinstance(dependencies, dict):
        raise HTTPException(
            status_code=400,
            detail="dependencies must be a JSON object"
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

    if not isinstance(dev_dependencies, dict):
        raise HTTPException(
            status_code=400,
            detail="devDependencies must be a JSON object"
        )

    if not dependencies and not dev_dependencies:
        return {
            "error": "No dependencies found in the uploaded JSON file"
        }

    all_dependencies = {}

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

    if not all_dependencies:
        return {
            "error": "No dependencies found in package.json"
        }

    dependency_versions = {}

    for name, info in all_dependencies.items():
        dependency_versions[name] = info["version"]

    results = await scan_dependencies(dependency_versions)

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
        result["remediation_available"] = priority["remediation_available"]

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

    project_score = calculate_project_score(results)


    response = {
        "project": {
            "name": package_data.get("name", "Unnamed Project"),
            "total_dependencies": len(results),
            "total_vulnerabilities": total,
            "risk": risk,
            "trust_score": project_score["trust_score"],
            "confidence": project_score["confidence"]
        },
        "severity": {
            "critical": critical,
            "high": high,
            "moderate": moderate,
            "low": low
        }
    }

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
                    "total_vulnerabilities", 0
                )
            }
            for package in results
        ]

    return response