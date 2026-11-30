import json
import pytest
from fastapi.testclient import TestClient

from main import app
from services.dependency_service import parse_package_lock
from services.ecosystem_service import detect_ecosystem_from_filename


client = TestClient(app)


def test_detect_ecosystem_from_filename_lockfile():
    assert detect_ecosystem_from_filename("package-lock.json") == "npm"
    assert detect_ecosystem_from_filename("frontend/package-lock.json") == "npm"
    assert detect_ecosystem_from_filename("package.json") == "npm"
    assert detect_ecosystem_from_filename("requirements.txt") == "pypi"
    assert detect_ecosystem_from_filename("pom.xml") == "maven"
    assert detect_ecosystem_from_filename("Cargo.toml") is None


def test_parse_package_lock_v2_v3_exact_versions():
    lock_payload = {
        "name": "web-app",
        "lockfileVersion": 3,
        "packages": {
            "": {
                "name": "web-app",
                "dependencies": {
                    "express": "^4.18.0",
                },
                "devDependencies": {
                    "jest": "~29.5.0",
                },
            },
            "node_modules/express": {
                "version": "4.18.2",
            },
            "node_modules/jest": {
                "version": "29.5.0",
                "dev": True,
            },
        },
    }

    parsed = parse_package_lock(json.dumps(lock_payload))

    assert parsed["project_name"] == "web-app"
    assert parsed["ecosystem"] == "npm"
    assert parsed["is_lockfile"] is True
    assert parsed["resolution_source"] == "lockfile"
    assert parsed["unresolved_dependencies"] == []
    assert parsed["dependencies"] == {
        "express": {
            "version": "4.18.2",
            "type": "production",
            "is_lockfile": True,
            "resolution_source": "lockfile",
        },
        "jest": {
            "version": "29.5.0",
            "type": "development",
            "is_lockfile": True,
            "resolution_source": "lockfile",
        },
    }


def test_parse_package_lock_v1():
    lock_payload = {
        "name": "legacy-node-app",
        "lockfileVersion": 1,
        "dependencies": {
            "lodash": {
                "version": "4.17.21",
                "dev": False,
            },
            "eslint": {
                "version": "8.45.0",
                "dev": True,
            },
        },
    }

    parsed = parse_package_lock(json.dumps(lock_payload))

    assert parsed["project_name"] == "legacy-node-app"
    assert parsed["is_lockfile"] is True
    assert parsed["resolution_source"] == "lockfile"
    assert parsed["dependencies"]["lodash"]["version"] == "4.17.21"
    assert parsed["dependencies"]["lodash"]["type"] == "production"
    assert parsed["dependencies"]["eslint"]["version"] == "8.45.0"
    assert parsed["dependencies"]["eslint"]["type"] == "development"


def test_parse_package_lock_malformed_json():
    with pytest.raises(ValueError, match="Invalid JSON"):
        parse_package_lock("{not valid json")


def test_upload_package_lock_malformed_returns_400():
    response = client.post(
        "/upload-package",
        files={"file": ("package-lock.json", b"{bad json", "application/json")},
    )
    assert response.status_code == 400
    assert "Invalid JSON" in response.json()["detail"]


def test_upload_package_lock_runs_scan_with_pinned_versions(monkeypatch):
    captured = {}

    async def mock_scan_dependencies(dependency_versions, ecosystem="npm"):
        captured["dependency_versions"] = dependency_versions
        captured["ecosystem"] = ecosystem
        return [
            {
                "name": "express",
                "version": "4.18.2",
                "resolved_version": "4.18.2",
                "risk": "safe",
                "trust_score": 92,
                "total_vulnerabilities": 0,
                "critical": 0,
                "high": 0,
                "moderate": 0,
                "low": 0,
                "unknown": 0,
                "vulnerabilities": [],
                "remediation": [],
            }
        ]

    async def mock_graph_build(self, dependency_versions, ecosystem="npm"):
        return {"roots": [], "nodes": {}, "unresolved": [], "metrics": {}}

    monkeypatch.setattr("main.scan_dependencies", mock_scan_dependencies)
    monkeypatch.setattr("main.DependencyGraphResolver.build", mock_graph_build)

    lock_payload = {
        "name": "lock-test",
        "lockfileVersion": 3,
        "packages": {
            "": {
                "name": "lock-test",
                "dependencies": {"express": "^4.18.0"},
            },
            "node_modules/express": {"version": "4.18.2"},
        },
    }

    response = client.post(
        "/upload-package?detail=true",
        files={
            "file": (
                "package-lock.json",
                json.dumps(lock_payload).encode("utf-8"),
                "application/json",
            )
        },
    )

    assert response.status_code == 200
    assert captured["ecosystem"] == "npm"
    assert captured["dependency_versions"] == {"express": "4.18.2"}
    data = response.json()
    assert data["project"]["name"] == "lock-test"
    assert data["project"]["is_lockfile"] is True
    assert data["project"]["resolution_source"] == "lockfile"


def test_upload_custom_named_lockfile_runs_lockfile_parser(monkeypatch):
    captured = {}

    async def mock_scan_dependencies(dependency_versions, ecosystem="npm"):
        captured["dependency_versions"] = dependency_versions
        captured["ecosystem"] = ecosystem
        return [
            {
                "name": "lodash",
                "version": "4.17.21",
                "resolved_version": "4.17.21",
                "risk": "safe",
                "trust_score": 90,
                "total_vulnerabilities": 0,
                "critical": 0,
                "high": 0,
                "moderate": 0,
                "low": 0,
                "unknown": 0,
                "vulnerabilities": [],
                "remediation": [],
            }
        ]

    async def mock_graph_build(self, dependency_versions, ecosystem="npm"):
        return {"roots": [], "nodes": {}, "unresolved": [], "metrics": {}}

    monkeypatch.setattr("main.scan_dependencies", mock_scan_dependencies)
    monkeypatch.setattr("main.DependencyGraphResolver.build", mock_graph_build)

    lock_payload = {
        "name": "custom-lock-test",
        "lockfileVersion": 3,
        "packages": {
            "": {
                "name": "custom-lock-test",
                "dependencies": {"lodash": "^4.17.0"},
            },
            "node_modules/lodash": {"version": "4.17.21"},
        },
    }

    response = client.post(
        "/upload-package?detail=true",
        files={
            "file": (
                "dummy-lock.json",
                json.dumps(lock_payload).encode("utf-8"),
                "application/json",
            )
        },
    )

    assert response.status_code == 200
    assert captured["ecosystem"] == "npm"
    assert captured["dependency_versions"] == {"lodash": "4.17.21"}
    data = response.json()
    assert data["project"]["name"] == "custom-lock-test"
    assert data["project"]["is_lockfile"] is True
    assert data["project"]["resolution_source"] == "lockfile"
