import json

from fastapi.testclient import TestClient

from main import app


client = TestClient(app)


def test_root():
    response = client.get("/")

    assert response.status_code == 200

def test_upload_package(monkeypatch):
    async def mock_scan_dependencies(dependencies, ecosystem="npm"):
        return [
            {
                "name": "lodash",
                "version": "^4.17.0",
                "resolved_version": "4.17.21",
                "risk": "high",
                "trust_score": 62.5,
                "total_vulnerabilities": 2,
                "critical": 0,
                "high": 1,
                "moderate": 1,
                "low": 0,
                "remediation": [
                    {
                        "vulnerability_id": "TEST-001",
                        "severity": "high",
                        "action": "Update to a fixed version.",
                        "fixed_version": "4.17.22"
                    }
                ],
                "vulnerabilities": []
            }
        ]

    monkeypatch.setattr(
        "main.scan_dependencies",
        mock_scan_dependencies
    )

    package_json = """
    {
        "name": "api-test-project",
        "version": "1.0.0",
        "dependencies": {
            "lodash": "^4.17.0"
        }
    }
    """

    response = client.post(
        "/upload-package?detail=false",
        files={
            "file": (
                "package.json",
                package_json,
                "application/json"
            )
        }
    )

    assert response.status_code == 200

    data = response.json()

    assert "project" in data
    assert "severity" in data

    assert data["project"]["name"] == "api-test-project"
    assert data["project"]["total_dependencies"] == 1
    assert data["project"]["total_vulnerabilities"] == 2

    assert data["severity"]["critical"] == 0
    assert data["severity"]["high"] == 1
    assert data["severity"]["moderate"] == 1
    assert data["severity"]["low"] == 0

def test_upload_package_detail(monkeypatch):
    async def mock_scan_dependencies(dependencies, ecosystem="npm"):
        return [
            {
                "name": "lodash",
                "version": "^4.17.0",
                "resolved_version": "4.17.21",
                "type": "production",
                "risk": "high",
                "trust_score": 62.5,
                "total_vulnerabilities": 1,
                "critical": 0,
                "high": 1,
                "moderate": 0,
                "low": 0,
                "remediation": [],
                "vulnerabilities": []
            }
        ]

    monkeypatch.setattr(
        "main.scan_dependencies",
        mock_scan_dependencies
    )

    package_json = """
    {
        "name": "detail-test-project",
        "version": "1.0.0",
        "dependencies": {
            "lodash": "^4.17.0"
        }
    }
    """

    response = client.post(
        "/upload-package?detail=true",
        files={
            "file": (
                "package.json",
                package_json,
                "application/json"
            )
        }
    )

    assert response.status_code == 200

    data = response.json()

    assert "project" in data
    assert "severity" in data
    assert "dependencies" in data

    assert len(data["dependencies"]) == 1

    dependency = data["dependencies"][0]

    assert dependency["name"] == "lodash"
    assert dependency["version"] == "^4.17.0"
    assert dependency["resolved_version"] == "4.17.21"
    assert dependency["type"] == "production"
    assert dependency["trust_score"] == 62.5

def test_upload_package_invalid_file():
    response = client.post(
        "/upload-package",
        files={
            "file": (
                "test.txt",
                "this is not a package file",
                "text/plain"
            )
        }
    )

    assert response.status_code == 400

def test_upload_package_invalid_json():
    response = client.post(
        "/upload-package",
        files={
            "file": (
                "package.json",
                '{"name": "broken"',
                "application/json"
            )
        }
    )

    assert response.status_code == 400

def test_upload_package_rejects_invalid_dependencies_structure():
    response = client.post(
        "/upload-package",
        files={
            "file": (
                "package.json",
                '{"name": "test", "dependencies": []}',
                "application/json"
            )
        }
    )

    assert response.status_code == 400
    assert response.json()["detail"] == (
        "dependencies must be a JSON object"
    )

def test_upload_package_rejects_invalid_dependency_version():
    response = client.post(
        "/upload-package",
        files={
            "file": (
                "package.json",
                '{"dependencies": {"lodash": 123}}',
                "application/json"
            )
        }
    )

    assert response.status_code == 400
    assert response.json()["detail"] == (
        "Dependency versions must be strings"
    )

def test_upload_package_classifies_dependency_types(monkeypatch):

    async def mock_scan_dependencies(dependencies, ecosystem="npm"):
        return [
            {
                "name": "production-package",
                "version": dependencies["production-package"],
                "resolved_version": "1.0.0",
                "risk": "safe",
                "trust_score": 90,
                "total_vulnerabilities": 0,
                "critical": 0,
                "high": 0,
                "moderate": 0,
                "low": 0,
                "remediation": [],
                "vulnerabilities": []
            },
            {
                "name": "development-package",
                "version": dependencies["development-package"],
                "resolved_version": "1.0.0",
                "risk": "safe",
                "trust_score": 90,
                "total_vulnerabilities": 0,
                "critical": 0,
                "high": 0,
                "moderate": 0,
                "low": 0,
                "remediation": [],
                "vulnerabilities": []
            }
        ]

    monkeypatch.setattr(
        "main.scan_dependencies",
        mock_scan_dependencies
    )

    package = {
        "name": "test-project",
        "dependencies": {
            "production-package": "^1.0.0"
        },
        "devDependencies": {
            "development-package": "^1.0.0"
        }
    }

    response = client.post(
        "/upload-package",
        files={
            "file": (
                "package.json",
                json.dumps(package),
                "application/json"
            )
        }
    )

    assert response.status_code == 200

    data = response.json()

    results = data["dependencies"]

    production = next(
        item for item in results
        if item["name"] == "production-package"
    )

    development = next(
        item for item in results
        if item["name"] == "development-package"
    )

    assert production["type"] == "production"
    assert development["type"] == "development"

def test_scan_package_for_ecosystem_npm(monkeypatch):
    async def mock_get_package(ecosystem, package_name):
        return {
            "name": "express",
            "dist-tags": {"latest": "5.3.0"},
            "description": "Fast web framework"
        }

    async def mock_get_vulnerabilities(name, version, ecosystem):
        assert name == "express"
        assert version == "5.3.0"
        assert ecosystem == "npm"
        return []

    def mock_analyze_package(package, version):
        return {
            "name": "express",
            "version": version,
            "description": "Fast web framework"
        }

    monkeypatch.setattr(
        "main.get_package_for_ecosystem",
        mock_get_package
    )
    monkeypatch.setattr(
        "main.get_vulnerabilities",
        mock_get_vulnerabilities
    )
    monkeypatch.setattr(
        "main.analyze_package",
        mock_analyze_package
    )

    response = client.get("/scan/ecosystem/npm/express")

    assert response.status_code == 200
    data = response.json()
    assert data["package"]["name"] == "express"
    assert data["package"]["ecosystem"] == "npm"
    assert data["package"]["version"] == "5.3.0"
    assert data["security"]["total_vulnerabilities"] == 0


def test_scan_package_for_ecosystem_pypi(monkeypatch):
    async def mock_get_package(ecosystem, package_name):
        return {
            "info": {
                "name": "requests",
                "version": "2.34.2",
                "summary": "Python HTTP for Humans."
            }
        }

    async def mock_scan_dependencies(dependencies, ecosystem):
        assert dependencies == {"requests": "2.34.2"}
        assert ecosystem == "pypi"

        return [{
            "resolved_version": "2.34.2",
            "risk": "high",
            "trust_risk": "medium",
            "trust_score": 75,
            "total_vulnerabilities": 1,
            "critical": 0,
            "high": 1,
            "moderate": 0,
            "low": 0,
            "unknown": 0,
            "vulnerability_score": 60,
            "maintenance_score": 80,
            "popularity_score": 90,
            "dependency_health_score": 100,
            "maintenance_evidence_completeness": 100,
            "vulnerabilities": [
                {"id": "TEST-001", "severity": "high"}
            ]
        }]

    monkeypatch.setattr(
        "main.get_package_for_ecosystem",
        mock_get_package
    )
    monkeypatch.setattr(
        "main.scan_dependencies",
        mock_scan_dependencies
    )

    response = client.get("/scan/ecosystem/pypi/requests")

    assert response.status_code == 200
    data = response.json()
    assert data["package"]["name"] == "requests"
    assert data["package"]["ecosystem"] == "pypi"
    assert data["package"]["version"] == "2.34.2"
    assert data["security"]["high"] == 1
    assert data["security"]["total_vulnerabilities"] == 1


def test_scan_package_for_ecosystem_maven(monkeypatch):
    async def mock_get_package(ecosystem, package_name):
        return {
            "name": "org.apache.commons:commons-lang3",
            "version": "3.21.0",
            "description": "Apache Commons Lang"
        }

    async def mock_scan_dependencies(dependencies, ecosystem):
        assert dependencies == {
            "org.apache.commons:commons-lang3": "3.21.0"
        }
        assert ecosystem == "maven"

        return [{
            "resolved_version": "3.21.0",
            "risk": "moderate",
            "trust_risk": "low",
            "trust_score": 85,
            "total_vulnerabilities": 1,
            "critical": 0,
            "high": 0,
            "moderate": 1,
            "low": 0,
            "unknown": 0,
            "vulnerability_score": 80,
            "maintenance_score": 90,
            "popularity_score": 85,
            "dependency_health_score": 100,
            "maintenance_evidence_completeness": 100,
            "vulnerabilities": [
                {"id": "TEST-002", "severity": "moderate"}
            ]
        }]

    monkeypatch.setattr(
        "main.get_package_for_ecosystem",
        mock_get_package
    )
    monkeypatch.setattr(
        "main.scan_dependencies",
        mock_scan_dependencies
    )

    response = client.get(
        "/scan/ecosystem/maven/org.apache.commons:commons-lang3"
    )

    assert response.status_code == 200
    data = response.json()
    assert data["package"]["ecosystem"] == "maven"
    assert data["package"]["version"] == "3.21.0"
    assert data["security"]["moderate"] == 1


def test_scan_package_for_ecosystem_unsupported():
    response = client.get("/scan/ecosystem/unsupported/example")

    assert response.status_code == 400
    assert "Unsupported ecosystem" in response.json()["detail"]


def test_scan_package_for_ecosystem_not_found(monkeypatch):
    async def mock_get_package(ecosystem, package_name):
        return None

    monkeypatch.setattr(
        "main.get_package_for_ecosystem",
        mock_get_package
    )

    response = client.get("/scan/ecosystem/npm/nonexistent-package")

    assert response.status_code == 404
    assert response.json()["detail"] == "Package not found"

def test_scan_project_defaults_to_npm(monkeypatch):
    async def mock_scan_dependencies(dependencies, ecosystem="npm"):
        assert ecosystem == "npm"
        assert dependencies == {"express": "4.21.0"}
        return []

    monkeypatch.setattr(
        "main.scan_dependencies",
        mock_scan_dependencies
    )

    response = client.post(
        "/scan-project",
        json={
            "dependencies": {
                "express": "4.21.0"
            }
        }
    )

    assert response.status_code == 200
    assert response.json()["project"]["risk"] == "safe"


def test_scan_project_supports_pypi(monkeypatch):
    async def mock_scan_dependencies(dependencies, ecosystem="npm"):
        assert ecosystem == "pypi"
        return []

    monkeypatch.setattr(
        "main.scan_dependencies",
        mock_scan_dependencies
    )

    response = client.post(
        "/scan-project",
        json={
            "ecosystem": "pypi",
            "dependencies": {
                "requests": "2.32.0"
            }
        }
    )

    assert response.status_code == 200


def test_scan_project_supports_maven(monkeypatch):
    async def mock_scan_dependencies(dependencies, ecosystem="npm"):
        assert ecosystem == "maven"
        return []

    monkeypatch.setattr(
        "main.scan_dependencies",
        mock_scan_dependencies
    )

    response = client.post(
        "/scan-project",
        json={
            "ecosystem": "maven",
            "dependencies": {
                "org.apache.commons:commons-lang3": "3.14.0"
            }
        }
    )

    assert response.status_code == 200


def test_scan_project_rejects_unsupported_ecosystem():
    response = client.post(
        "/scan-project",
        json={
            "ecosystem": "unsupported",
            "dependencies": {
                "example": "1.0.0"
            }
        }
    )

    assert response.status_code == 400


def test_scan_project_rejects_invalid_dependencies():
    response = client.post(
        "/scan-project",
        json={
            "ecosystem": "npm",
            "dependencies": []
        }
    )

    assert response.status_code == 400

def test_upload_requirements_txt(monkeypatch):
    async def mock_scan_dependencies(dependencies, ecosystem="npm"):
        assert ecosystem == "pypi"
        assert dependencies == {
            "requests": "==2.32.0",
            "flask": ">=3.0.0"
        }

        return [
            {
                "name": "requests",
                "version": "==2.32.0",
                "risk": "safe",
                "trust_score": 90,
                "total_vulnerabilities": 0,
                "critical": 0,
                "high": 0,
                "moderate": 0,
                "low": 0,
                "remediation": []
            },
            {
                "name": "flask",
                "version": ">=3.0.0",
                "risk": "safe",
                "trust_score": 90,
                "total_vulnerabilities": 0,
                "critical": 0,
                "high": 0,
                "moderate": 0,
                "low": 0,
                "remediation": []
            }
        ]

    monkeypatch.setattr(
        "main.scan_dependencies",
        mock_scan_dependencies
    )

    response = client.post(
        "/upload-package",
        files={
            "file": (
                "requirements.txt",
                "requests==2.32.0\nflask>=3.0.0\n",
                "text/plain"
            )
        }
    )

    assert response.status_code == 200

    data = response.json()

    assert data["project"]["ecosystem"] == "pypi"
    assert data["project"]["total_dependencies"] == 2

def test_upload_pom_with_managed_dependency(monkeypatch):
    import asyncio

    async def mock_scan_dependencies(dependencies, ecosystem="npm"):
        assert ecosystem == "maven"
        assert dependencies == {
            "org.springframework:spring-core": "6.2.0"
        }

        return []

    monkeypatch.setattr(
        "main.scan_dependencies",
        mock_scan_dependencies
    )

    pom = """
    <project xmlns="http://maven.apache.org/POM/4.0.0">
        <modelVersion>4.0.0</modelVersion>

        <groupId>com.example</groupId>
        <artifactId>test-project</artifactId>
        <version>1.0.0</version>

        <dependencyManagement>
            <dependencies>
                <dependency>
                    <groupId>org.springframework</groupId>
                    <artifactId>spring-core</artifactId>
                    <version>6.2.0</version>
                </dependency>
            </dependencies>
        </dependencyManagement>

        <dependencies>
            <dependency>
                <groupId>org.springframework</groupId>
                <artifactId>spring-core</artifactId>
            </dependency>
        </dependencies>
    </project>
    """

    response = client.post(
        "/upload-package",
        files={
            "file": (
                "pom.xml",
                pom,
                "application/xml"
            )
        }
    )

    assert response.status_code == 200

    data = response.json()

    assert data["project"]["ecosystem"] == "maven"
    assert data["project"]["total_dependencies"] == 0

def test_upload_pom_resolves_managed_dependency(monkeypatch):
    scanned_dependencies = {}

    async def mock_scan_dependencies(dependencies, ecosystem="npm"):
        scanned_dependencies["dependencies"] = dependencies
        scanned_dependencies["ecosystem"] = ecosystem

        return []

    monkeypatch.setattr(
        "main.scan_dependencies",
        mock_scan_dependencies
    )

    pom = """
    <project xmlns="http://maven.apache.org/POM/4.0.0">
        <modelVersion>4.0.0</modelVersion>

        <groupId>com.example</groupId>
        <artifactId>test-project</artifactId>
        <version>1.0.0</version>

        <dependencyManagement>
            <dependencies>
                <dependency>
                    <groupId>org.springframework</groupId>
                    <artifactId>spring-core</artifactId>
                    <version>6.2.0</version>
                </dependency>
            </dependencies>
        </dependencyManagement>

        <dependencies>
            <dependency>
                <groupId>org.springframework</groupId>
                <artifactId>spring-core</artifactId>
            </dependency>
        </dependencies>
    </project>
    """

    response = client.post(
        "/upload-package",
        files={
            "file": (
                "pom.xml",
                pom,
                "application/xml"
            )
        }
    )

    assert response.status_code == 200, (
        f"Upload failed: {response.status_code} - {response.text}"
    )

    assert scanned_dependencies["ecosystem"] == "maven"

    assert scanned_dependencies["dependencies"] == {
        "org.springframework:spring-core": "6.2.0"
    }

def test_upload_requirements_rejects_nested_file():
    response = client.post(
        "/upload-package",
        files={
            "file": (
                "requirements.txt",
                "-r base.txt\n",
                "text/plain",
            )
        },
    )

    assert response.status_code == 400
    assert response.json()["detail"] == (
        "Nested requirements files are not supported"
    )


def test_upload_requirements_rejects_editable_install():
    response = client.post(
        "/upload-package",
        files={
            "file": (
                "requirements.txt",
                "-e ./local-package\n",
                "text/plain",
            )
        },
    )

    assert response.status_code == 400
    assert response.json()["detail"] == (
        "Editable requirements are not supported"
    )


def test_upload_requirements_rejects_unsupported_option():
    response = client.post(
        "/upload-package",
        files={
            "file": (
                "requirements.txt",
                "--index-url https://example.com/simple\n",
                "text/plain",
            )
        },
    )

    assert response.status_code == 400
    assert response.json()["detail"] == (
        "Requirements file contains an unsupported option"
    )

def test_upload_requirements_rejects_invalid_syntax():
    response = client.post(
        "/upload-package",
        files={
            "file": (
                "requirements.txt",
                "requests===\n",
                "text/plain",
            )
        },
    )

    assert response.status_code == 400
    assert response.json()["detail"] == (
        "Invalid requirement: requests==="
    )

def test_upload_pom_inherits_parent_managed_dependency(monkeypatch):
    scanned = {}

    async def mock_resolve_parent_dependencies(pom_content):
        return {
            "org.springframework:spring-core": "6.2.0"
        }

    async def mock_scan_dependencies(dependencies, ecosystem="npm"):
        scanned["dependencies"] = dependencies
        scanned["ecosystem"] = ecosystem
        return []

    monkeypatch.setattr(
        "main._resolve_parent_dependencies",
        mock_resolve_parent_dependencies
    )

    monkeypatch.setattr(
        "main.scan_dependencies",
        mock_scan_dependencies
    )

    child_pom = """
    <project xmlns="http://maven.apache.org/POM/4.0.0">
        <modelVersion>4.0.0</modelVersion>

        <parent>
            <groupId>com.example</groupId>
            <artifactId>parent-project</artifactId>
            <version>1.0.0</version>
        </parent>

        <artifactId>child-project</artifactId>

        <dependencies>
            <dependency>
                <groupId>org.springframework</groupId>
                <artifactId>spring-core</artifactId>
            </dependency>
        </dependencies>
    </project>
    """

    response = client.post(
        "/upload-package",
        files={
            "file": (
                "pom.xml",
                child_pom,
                "application/xml"
            )
        }
    )

    assert response.status_code == 200, response.text
    assert scanned["ecosystem"] == "maven"
    assert scanned["dependencies"] == {
        "org.springframework:spring-core": "6.2.0"
    }

def test_child_pom_managed_version_overrides_parent(
    monkeypatch,
):
    from fastapi.testclient import TestClient
    from main import app

    client = TestClient(app)

    async def fake_resolve_parent_dependencies(pom_content):
        return {
            "org.springframework:spring-core": "6.2.0"
        }

    async def fake_scan_dependencies(
        dependencies,
        ecosystem="npm",
    ):
        assert ecosystem == "maven"
        assert dependencies[
            "org.springframework:spring-core"
        ] == "6.3.0"

        return [
            {
                "name": "org.springframework:spring-core",
                "version": "6.3.0",
                "type": "production",
                "risk": "safe",
                "total_vulnerabilities": 0,
                "critical": 0,
                "high": 0,
                "moderate": 0,
                "low": 0,
                "trust_score": 90,
                "remediation": [],
            }
        ]

    monkeypatch.setattr(
        "main._resolve_parent_dependencies",
        fake_resolve_parent_dependencies,
    )
    monkeypatch.setattr(
        "main.scan_dependencies",
        fake_scan_dependencies,
    )

    pom = """<?xml version="1.0"?>
    <project>
        <modelVersion>4.0.0</modelVersion>
        <groupId>com.example</groupId>
        <artifactId>child-project</artifactId>
        <version>1.0.0</version>

        <dependencyManagement>
            <dependencies>
                <dependency>
                    <groupId>org.springframework</groupId>
                    <artifactId>spring-core</artifactId>
                    <version>6.3.0</version>
                </dependency>
            </dependencies>
        </dependencyManagement>

        <dependencies>
            <dependency>
                <groupId>org.springframework</groupId>
                <artifactId>spring-core</artifactId>
            </dependency>
        </dependencies>
    </project>
    """

    response = client.post(
        "/upload-package",
        files={
            "file": (
                "pom.xml",
                pom.encode(),
                "application/xml",
            )
        },
    )

    assert response.status_code == 200

def test_explicit_dependency_version_overrides_managed_versions(
    monkeypatch,
):
    from fastapi.testclient import TestClient
    from main import app

    client = TestClient(app)

    async def fake_resolve_parent_dependencies(pom_content):
        return {
            "org.springframework:spring-core": "6.2.0"
        }

    async def fake_scan_dependencies(
        dependencies,
        ecosystem="npm",
    ):
        assert ecosystem == "maven"
        assert dependencies[
            "org.springframework:spring-core"
        ] == "6.4.0"

        return [
            {
                "name": "org.springframework:spring-core",
                "version": "6.4.0",
                "type": "production",
                "risk": "safe",
                "total_vulnerabilities": 0,
                "critical": 0,
                "high": 0,
                "moderate": 0,
                "low": 0,
                "trust_score": 90,
                "remediation": [],
            }
        ]

    monkeypatch.setattr(
        "main._resolve_parent_dependencies",
        fake_resolve_parent_dependencies,
    )
    monkeypatch.setattr(
        "main.scan_dependencies",
        fake_scan_dependencies,
    )

    pom = """<?xml version="1.0"?>
    <project>
        <modelVersion>4.0.0</modelVersion>
        <groupId>com.example</groupId>
        <artifactId>child-project</artifactId>
        <version>1.0.0</version>

        <dependencyManagement>
            <dependencies>
                <dependency>
                    <groupId>org.springframework</groupId>
                    <artifactId>spring-core</artifactId>
                    <version>6.4.0</version>
                </dependency>
            </dependencies>
        </dependencyManagement>

        <dependencies>
            <dependency>
                <groupId>org.springframework</groupId>
                <artifactId>spring-core</artifactId>
            </dependency>
        </dependencies>
    </project>
    """

    response = client.post(
        "/upload-package",
        files={
            "file": (
                "pom.xml",
                pom.encode(),
                "application/xml",
            )
        },
    )

    assert response.status_code == 200

def test_upload_pom_reports_unresolved_dependencies(monkeypatch):
    scanned = {}

    async def mock_scan_dependencies(dependencies, ecosystem="npm"):
        scanned["dependencies"] = dependencies
        scanned["ecosystem"] = ecosystem
        return []

    monkeypatch.setattr(
        "main.scan_dependencies",
        mock_scan_dependencies,
    )

    pom = """
    <project xmlns="http://maven.apache.org/POM/4.0.0">
        <modelVersion>4.0.0</modelVersion>
        <groupId>com.example</groupId>
        <artifactId>test-project</artifactId>
        <version>1.0.0</version>

        <dependencies>
            <dependency>
                <groupId>org.example</groupId>
                <artifactId>resolved-library</artifactId>
                <version>1.2.3</version>
            </dependency>
            <dependency>
                <groupId>org.example</groupId>
                <artifactId>unresolved-library</artifactId>
            </dependency>
        </dependencies>
    </project>
    """

    response = client.post(
        "/upload-package",
        files={
            "file": (
                "pom.xml",
                pom,
                "application/xml",
            )
        },
    )

    assert response.status_code == 200

    assert scanned["ecosystem"] == "maven"

    assert scanned["dependencies"] == {
        "org.example:resolved-library": "1.2.3"
    }

    data = response.json()

    assert "unresolved_dependencies" in data

    assert data["unresolved_dependencies"] == [
        {
            "name": "org.example:unresolved-library",
            "reason": "Version could not be resolved",
        }
    ]

def test_upload_pom_with_only_unresolved_dependencies(monkeypatch):
    async def mock_scan_dependencies(dependencies, ecosystem="npm"):
        assert ecosystem == "maven"
        assert dependencies == {}
        return []

    monkeypatch.setattr(
        "main.scan_dependencies",
        mock_scan_dependencies,
    )

    pom = """
    <project xmlns="http://maven.apache.org/POM/4.0.0">
        <modelVersion>4.0.0</modelVersion>
        <groupId>com.example</groupId>
        <artifactId>test-project</artifactId>
        <version>1.0.0</version>

        <dependencies>
            <dependency>
                <groupId>org.example</groupId>
                <artifactId>unknown-library</artifactId>
            </dependency>
        </dependencies>
    </project>
    """

    response = client.post(
        "/upload-package",
        files={
            "file": (
                "pom.xml",
                pom,
                "application/xml",
            )
        },
    )

    assert response.status_code == 200

    data = response.json()

    assert data["project"]["ecosystem"] == "maven"
    assert data["unresolved_dependencies"] == [
        {
            "name": "org.example:unknown-library",
            "reason": "Version could not be resolved",
        }
    ]

def test_upload_project_total_includes_unknown_severity(monkeypatch):
    async def mock_scan_dependencies(dependencies, ecosystem="npm"):
        return [
            {
                "name": "requests",
                "version": "2.32.0",
                "risk": "moderate",
                "trust_score": 75,
                "total_vulnerabilities": 4,
                "critical": 0,
                "high": 0,
                "moderate": 2,
                "low": 0,
                "unknown": 2,
                "remediation": [],
            }
        ]

    monkeypatch.setattr(
        "main.scan_dependencies",
        mock_scan_dependencies,
    )

    response = client.post(
        "/upload-package",
        files={
            "file": (
                "requirements.txt",
                "requests==2.32.0\n",
                "text/plain",
            )
        },
    )

    assert response.status_code == 200

    data = response.json()

    assert data["project"]["total_vulnerabilities"] == 4
    assert data["severity"]["moderate"] == 2
    assert data["dependencies"][0]["total_vulnerabilities"] == 4

def test_upload_package_applies_graph_penalties(monkeypatch):
    async def mock_scan_dependencies(dependencies, ecosystem="npm"):
        return [
            {
                "name": "lodash",
                "version": "4.17.0",
                "resolved_version": "4.17.0",
                "risk": "safe",
                "trust_score": 90.0,
                "trust_risk": "low",
                "vulnerability_score": 100,
                "maintenance_score": 100,
                "popularity_score": 100,
                "dependency_health_score": 100,
                "has_repository": True,
                "has_maintainers": True,
                "total_vulnerabilities": 0,
                "critical": 0,
                "high": 0,
                "moderate": 0,
                "low": 0,
                "remediation": [],
                "vulnerabilities": []
            }
        ]

    async def mock_build(self, dependencies, ecosystem="npm"):
        return {
            "roots": ["lodash@4.17.0"],
            "nodes": {
                "lodash@4.17.0": {
                    "name": "lodash",
                    "version": "4.17.0",
                    "ecosystem": "npm"
                }
            },
            "unresolved": [],
            "metrics": {
                "lodash@4.17.0": {
                    "bfs": ["lodash@4.17.0"],
                    "depth": 1,
                    "width": 1,
                    "has_cycle": True
                }
            }
        }

    monkeypatch.setattr("main.scan_dependencies", mock_scan_dependencies)
    monkeypatch.setattr(
        "main.DependencyGraphResolver.build",
        mock_build
    )

    package_json = json.dumps({
        "name": "graph-test-project",
        "version": "1.0.0",
        "dependencies": {
            "lodash": "4.17.0"
        }
    })

    response = client.post(
        "/upload-package?detail=true",
        files={
            "file": (
                "package.json",
                package_json,
                "application/json"
            )
        }
    )

    assert response.status_code == 200

    dependency = response.json()["dependencies"][0]

    assert dependency["dependency_health_score"] == 75
    assert dependency["trust_score"] < 100


def test_upload_pom_rejects_xxe_dtd():
    xxe_pom = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE foo [
  <!ENTITY xxe SYSTEM "file:///etc/passwd">
]>
<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>&xxe;</artifactId>
  <version>1.0.0</version>
</project>
"""

    response = client.post(
        "/upload-package",
        files={
            "file": (
                "pom.xml",
                xxe_pom,
                "application/xml"
            )
        }
    )

    assert response.status_code == 400
    assert response.json()["detail"] == "Invalid Maven POM XML"


def test_upload_test_project_json_runs_full_scan(monkeypatch):
    async def mock_scan_dependencies(dependencies, ecosystem="npm"):
        assert ecosystem == "npm"
        assert "lodash" in dependencies
        assert "express" in dependencies

        return [
            {
                "name": "lodash",
                "version": "^4.17.20",
                "resolved_version": "4.17.20",
                "has_repository": True,
                "has_maintainers": True,
                "risk": "high",
                "trust_score": 65.0,
                "trust_risk": "moderate",
                "vulnerability_score": 50.0,
                "maintenance_score": 80.0,
                "maintenance_evidence_completeness": 100.0,
                "popularity_score": 95.0,
                "dependency_health_score": 85.0,
                "total_vulnerabilities": 1,
                "critical": 0,
                "high": 1,
                "moderate": 0,
                "low": 0,
                "unknown": 0,
                "vulnerabilities": [
                    {
                        "id": "GHSA-35jh-r3h4-6jhm",
                        "severity": "high",
                    }
                ],
                "remediation": [],
            },
            {
                "name": "express",
                "version": "^4.18.2",
                "resolved_version": "4.18.2",
                "has_repository": True,
                "has_maintainers": True,
                "risk": "safe",
                "trust_score": 92.0,
                "trust_risk": "low",
                "vulnerability_score": 100.0,
                "maintenance_score": 85.0,
                "maintenance_evidence_completeness": 100.0,
                "popularity_score": 98.0,
                "dependency_health_score": 90.0,
                "total_vulnerabilities": 0,
                "critical": 0,
                "high": 0,
                "moderate": 0,
                "low": 0,
                "unknown": 0,
                "vulnerabilities": [],
                "remediation": [],
            },
        ]

    async def mock_graph_build(self, dependencies, ecosystem="npm"):
        assert ecosystem == "npm"
        return {
            "roots": ["npm:lodash@4.17.20", "npm:express@4.18.2"],
            "nodes": {
                "npm:lodash@4.17.20": {"name": "lodash", "version": "4.17.20", "ecosystem": "npm"},
                "npm:express@4.18.2": {"name": "express", "version": "4.18.2", "ecosystem": "npm"},
            },
            "unresolved": [],
            "metrics": {},
        }

    async def mock_get_vulnerabilities(name, version, ecosystem="npm"):
        return []

    monkeypatch.setattr("main.scan_dependencies", mock_scan_dependencies)
    monkeypatch.setattr("main.DependencyGraphResolver.build", mock_graph_build)
    monkeypatch.setattr("main.get_vulnerabilities", mock_get_vulnerabilities)

    test_project_json = json.dumps({
        "name": "test-project",
        "version": "1.0.0",
        "dependencies": {
            "lodash": "^4.17.20",
            "express": "^4.18.2",
        },
    })

    response = client.post(
        "/upload-package?detail=true",
        files={
            "file": (
                "test_project.json",
                test_project_json,
                "application/json",
            )
        },
    )

    assert response.status_code == 200
    data = response.json()
    assert data["project"]["ecosystem"] == "npm"
    assert data["project"]["total_dependencies"] == 2
    assert data["project"]["total_vulnerabilities"] == 1
    assert data["project"]["risk"] == "high"
    assert data["project"]["trust_score"] > 0
    assert data["project"]["confidence"] > 0
    assert len(data["dependency_graph"]["nodes"]) == 2