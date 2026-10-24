import pytest
from services.npm_service import resolve_npm_version
from services.dependency_service import scan_dependencies, scan_dependencies_with_existing_graph

def test_exact_version():
    package = {
        "dist-tags": {
            "latest": "4.17.21"
        },
        "versions": {
            "4.17.20": {},
            "4.17.21": {}
        }
    }

    result = resolve_npm_version(
        package,
        "4.17.20"
    )

    assert result == "4.17.20"


def test_caret_range():
    package = {
        "dist-tags": {
            "latest": "4.17.21"
        },
        "versions": {
            "4.17.0": {},
            "4.17.10": {},
            "4.17.21": {}
        }
    }

    result = resolve_npm_version(
        package,
        "^4.17.0"
    )

    assert result == "4.17.21"


def test_tilde_range():
    package = {
        "dist-tags": {
            "latest": "4.17.0"
        },
        "versions": {
            "4.17.0": {},
            "4.17.5": {},
            "4.18.0": {}
        }
    }

    result = resolve_npm_version(
        package,
        "~4.17.0"
    )

    assert result == "4.17.5"


def test_invalid_range():
    package = {
        "dist-tags": {
            "latest": "4.17.21"
        },
        "versions": {
            "4.17.21": {}
        }
    }

    result = resolve_npm_version(
        package,
        "^999.0.0"
    )

    assert result is None

@pytest.mark.asyncio
async def test_scan_dependencies_success(monkeypatch):

    async def mock_get_package_version(
        ecosystem,
        package_name,
        version_spec
    ):
        return {
            "name": package_name,
            "version": "4.17.21",
            "repository": {
                "type": "git",
                "url": "https://github.com/test/test"
            },
            "maintainers": [
                {"name": "test"}
            ],
            "time": {
                "modified": "2026-01-01T00:00:00.000Z"
            },
            "dependencies": {
                "test-dependency": "1.0.0"
            }
        }, "4.17.21"

    async def mock_get_vulnerabilities(
        package_name,
        version,
        ecosystem="npm"
    ):
        return [
            {
                "id": "TEST-001",
                "summary": "Test vulnerability",
                "details": "Test vulnerability details",
                "severity": "high",
                "affected_range": ["4.0.0 → 4.17.21"],
                "fixed_version": "4.17.22"
            }
        ]

    async def mock_get_downloads(ecosystem,package_name):
        return 1000000

    monkeypatch.setattr(
        "services.dependency_service.get_package_version_for_ecosystem",
        mock_get_package_version
    )

    monkeypatch.setattr(
        "services.dependency_service.get_vulnerabilities",
        mock_get_vulnerabilities
    )

    monkeypatch.setattr(
        "services.dependency_service.get_downloads_for_ecosystem",
        mock_get_downloads
    )

    result = await scan_dependencies({
        "lodash": "^4.17.0"
    })

    assert len(result) == 1

    dependency = result[0]

    assert dependency["name"] == "lodash"
    assert dependency["version"] == "^4.17.0"
    assert dependency["resolved_version"] == "4.17.21"

    assert dependency["risk"] == "high"
    assert dependency["high"] == 1
    assert dependency["total_vulnerabilities"] == 1

    assert dependency["trust_score"] is not None
    assert dependency["maintenance_score"] is not None
    assert dependency["popularity_score"] is not None
    assert dependency["dependency_health_score"] is not None

    assert len(dependency["remediation"]) == 1
    assert dependency["remediation"][0]["fixed_version"] == "4.17.22"

@pytest.mark.asyncio
async def test_scan_dependencies_handles_failure(monkeypatch):

    async def mock_get_package_version(
        ecosystem,
        package_name,
        version_spec
    ):
        if package_name == "broken-package":
            raise Exception("Package retrieval failed")

        return {
            "name": package_name,
            "version": "4.17.21",
            "repository": {
                "type": "git",
                "url": "https://github.com/test/test"
            },
            "maintainers": [
                {"name": "test"}
            ],
            "time": {
                "modified": "2026-01-01T00:00:00.000Z"
            },
            "dependencies": {}
        }, "4.17.21"

    async def mock_get_vulnerabilities(
        package_name,
        version,
        ecosystem="npm"
    ):
        return []

    async def mock_get_downloads(
        ecosystem,
        package_name
    ):
        return 1000000

    monkeypatch.setattr(
        "services.dependency_service.get_package_version_for_ecosystem",
        mock_get_package_version
    )

    monkeypatch.setattr(
        "services.dependency_service.get_vulnerabilities",
        mock_get_vulnerabilities
    )

    monkeypatch.setattr(
        "services.dependency_service.get_downloads_for_ecosystem",
        mock_get_downloads
    )

    result = await scan_dependencies({
        "lodash": "^4.17.0",
        "broken-package": "1.0.0"
    })

    assert len(result) == 2

    successful_dependency = result[0]
    failed_dependency = result[1]

    assert successful_dependency["name"] == "lodash"
    assert successful_dependency["risk"] == "safe"

    assert failed_dependency["name"] == "broken-package"
    assert failed_dependency["risk"] == "unknown"
    assert failed_dependency["vulnerabilities"] == []
    assert failed_dependency["error"] == (
        "Unable to retrieve package metadata."
    )

@pytest.mark.asyncio
async def test_scan_dependencies_handles_vulnerability_failure(monkeypatch):

    async def mock_get_package_version(
        ecosystem,
        package_name,
        version_spec
    ):
        return {
            "name": package_name,
            "version": "4.17.21",
            "repository": {
                "type": "git",
                "url": "https://github.com/test/test"
            },
            "maintainers": [
                {"name": "test"}
            ],
            "time": {
                "modified": "2026-01-01T00:00:00.000Z"
            },
            "dependencies": {}
        }, "4.17.21"

    async def mock_get_vulnerabilities(
        package_name,
        version,
        ecosystem="npm"
    ):
        if package_name == "broken-osv-package":
            raise Exception("OSV request failed")

        return []

    async def mock_get_downloads(ecosystem,package_name):
        return 1000000

    monkeypatch.setattr(
        "services.dependency_service.get_package_version_for_ecosystem",
        mock_get_package_version
    )

    monkeypatch.setattr(
        "services.dependency_service.get_vulnerabilities",
        mock_get_vulnerabilities
    )

    monkeypatch.setattr(
        "services.dependency_service.get_downloads_for_ecosystem",
        mock_get_downloads
    )

    result = await scan_dependencies({
        "lodash": "4.17.21",
        "broken-osv-package": "1.0.0"
    })

    assert len(result) == 2

    successful_dependency = result[0]
    failed_dependency = result[1]

    assert successful_dependency["name"] == "lodash"
    assert successful_dependency["risk"] == "safe"

    assert failed_dependency["name"] == "broken-osv-package"
    assert failed_dependency["risk"] == "unknown"
    assert failed_dependency["resolved_version"] == "4.17.21"
    assert failed_dependency["vulnerabilities"] == []
    assert failed_dependency["error"] == (
        "Unable to retrieve vulnerability information."
    )

@pytest.mark.asyncio
async def test_dependency_scan_uses_ecosystem_severity(monkeypatch):

    async def mock_get_package_version(
            ecosystem,
            package_name, 
            version):
        return {
            "name": package_name,
            "repository": {
                "url": "https://github.com/test/test"
            },
            "maintainers": [
                {"name": "test"}
            ],
            "time": {
                "modified": "2026-01-01T00:00:00.000Z"
            },
            "dependencies": {}
        }, "1.0.0"

    async def mock_get_vulnerabilities(package_name, version,ecosystem="npm"):
        return [
            {
                "id": "TEST-001",
                "summary": "Test vulnerability",
                "details": "Test vulnerability details",
                "severity": "high",
                "affected_range": ["0 → 1.1.0"],
                "fixed_version": "1.1.0"
            }
        ]

    async def mock_get_downloads(
            ecosystem,
            package_name):
        return 1000000

    monkeypatch.setattr(
        "services.dependency_service.get_package_version_for_ecosystem",
        mock_get_package_version
    )

    monkeypatch.setattr(
        "services.dependency_service.get_vulnerabilities",
        mock_get_vulnerabilities
    )

    monkeypatch.setattr(
        "services.dependency_service.get_downloads_for_ecosystem",
        mock_get_downloads
    )

    dependencies = {
        "test-package": "^1.0.0"
    }

    results = await scan_dependencies(
        dependencies
    )

    assert len(results) == 1
    assert results[0]["high"] == 1
    assert results[0]["risk"] == "high"
    assert results[0]["total_vulnerabilities"] == 1

@pytest.mark.asyncio
async def test_dependency_scan_includes_script_security(monkeypatch):

    async def mock_get_package_version(
            ecosysten,
            package_name, 
            version):
        return {
            "name": package_name,
            "scripts": {
                "postinstall": "node setup.js"
            },
            "repository": {
                "url": "https://github.com/test/test"
            },
            "maintainers": [
                {"name": "test"}
            ],
            "time": {
                "modified": "2026-01-01T00:00:00.000Z"
            },
            "dependencies": {}
        }, "1.0.0"

    async def mock_get_vulnerabilities(package_name, version,ecosystem="npm"):
        return []

    async def mock_get_downloads(ecosystem,package_name):
        return 1000000

    monkeypatch.setattr(
        "services.dependency_service.get_package_version_for_ecosystem",
        mock_get_package_version
    )

    monkeypatch.setattr(
        "services.dependency_service.get_vulnerabilities",
        mock_get_vulnerabilities
    )

    monkeypatch.setattr(
        "services.dependency_service.get_downloads_for_ecosystem",
        mock_get_downloads
    )

    results = await scan_dependencies({
        "test-package": "^1.0.0"
    })

    assert len(results) == 1

    script_security = results[0]["script_security"]

    assert script_security["has_lifecycle_scripts"] is True
    assert script_security["risk"] == "review"
    assert len(script_security["lifecycle_scripts"]) == 1
    assert script_security["lifecycle_scripts"][0]["name"] == "postinstall"

@pytest.mark.asyncio
async def test_dependency_scan_handles_unknown_severity(monkeypatch):

    async def mock_get_package_version(
            ecosystem,
            package_name, 
            version):
        return {
            "name": package_name,
            "repository": {
                "url": "https://github.com/test/test"
            },
            "maintainers": [
                {"name": "test"}
            ],
            "time": {
                "modified": "2026-01-01T00:00:00.000Z"
            },
            "dependencies": {}
        }, "1.0.0"

    async def mock_get_vulnerabilities(package_name, version,ecosystem="npm"):
        return [
            {
                "id": "TEST-UNKNOWN-001",
                "summary": "Test vulnerability with unknown severity",
                "details": "Severity is not available.",
                "severity": "unknown",
                "affected_range": [],
                "fixed_version": None
            }
        ]

    async def mock_get_downloads(ecosystem,package_name):
        return 1000000

    monkeypatch.setattr(
        "services.dependency_service.get_package_version_for_ecosystem",
        mock_get_package_version
    )

    monkeypatch.setattr(
        "services.dependency_service.get_vulnerabilities",
        mock_get_vulnerabilities
    )

    monkeypatch.setattr(
        "services.dependency_service.get_downloads_for_ecosystem",
        mock_get_downloads
    )

    results = await scan_dependencies({
        "test-package": "^1.0.0"
    })

    assert len(results) == 1
    assert results[0]["unknown"] == 1
    assert results[0]["total_vulnerabilities"] == 1
    assert results[0]["risk"] == "unknown"
    assert len(results[0]["remediation"]) == 1
    assert results[0]["remediation"][0]["fixed_version"] is None

@pytest.mark.asyncio
async def test_pypi_ecosystem_adapter(monkeypatch):

    async def mock_get_package_version(
        ecosystem,
        package_name,
        version_spec
    ):
        assert ecosystem == "pypi"
        assert package_name == "requests"
        assert version_spec == "2.32.0"

        return {
            "name": "requests",
            "version": "2.32.0"
        }, "2.32.0"

    monkeypatch.setattr(
        "services.dependency_service.get_package_version_for_ecosystem",
        mock_get_package_version
    )

    result = await scan_dependencies(
        {
            "requests": "2.32.0"
        },
        ecosystem="pypi"
    )

    assert result[0]["name"] == "requests"
    assert result[0]["version"] == "2.32.0"

@pytest.mark.asyncio
async def test_pypi_dependency_scan(monkeypatch):

    async def mock_get_package_version(
        ecosystem,
        package_name,
        version_spec
    ):
        assert ecosystem == "pypi"

        return {
            "name": "requests",
            "version": "2.32.0",
            "description": "HTTP library",
            "repository": "https://github.com/psf/requests",
            "maintainers": [
                {"name": "Kenneth Reitz"}
            ],
            "time": {},
            "dependencies": {}
        }, "2.32.0"

    async def mock_get_vulnerabilities(
        package_name,
        version,
        ecosystem="npm"
    ):
        assert ecosystem == "PyPI"
        return []

    async def mock_get_downloads(
        ecosystem,
        package_name
    ):
        assert ecosystem == "pypi"
        assert package_name == "requests"

        return 1234567

    monkeypatch.setattr(
        "services.dependency_service.get_package_version_for_ecosystem",
        mock_get_package_version
    )

    monkeypatch.setattr(
        "services.dependency_service.get_vulnerabilities",
        mock_get_vulnerabilities
    )

    monkeypatch.setattr(
        "services.dependency_service.get_downloads_for_ecosystem",
        mock_get_downloads
    )

    results = await scan_dependencies(
        {
            "requests": ">=2.30,<3.0"
        },
        ecosystem="pypi"
    )

    assert len(results) == 1

    dependency = results[0]

    assert dependency["name"] == "requests"
    assert dependency["resolved_version"] == "2.32.0"
    assert dependency["total_vulnerabilities"] == 0
    assert dependency["risk"] == "safe"
    assert dependency["popularity_score"] is not None
    assert dependency["trust_score"] is not None

@pytest.mark.asyncio
@pytest.mark.parametrize(
    "ecosystem, expected",
    [
        ("npm", "npm"),
        ("pypi", "PyPI"),
        ("maven", "Maven"),
    ]
)
async def test_scan_uses_correct_osv_ecosystem(
    monkeypatch,
    ecosystem,
    expected
):
    captured = {}

    async def mock_get_package_version(
        ecosystem,
        package_name,
        version_spec
    ):
        return {
            "name": package_name,
            "repository": "https://example.com/repo",
            "maintainers": [{"name": "test"}],
            "time": {"modified": "2026-10-01T00:00:00Z"},
            "dependencies": {}
        }, "1.0.0"

    async def mock_get_vulnerabilities(
        package_name,
        version,
        ecosystem="npm"
    ):
        captured["ecosystem"] = ecosystem
        return []

    async def mock_get_downloads(ecosystem, package_name):
        return 1000

    monkeypatch.setattr(
        "services.dependency_service.get_package_version_for_ecosystem",
        mock_get_package_version
    )
    monkeypatch.setattr(
        "services.dependency_service.get_vulnerabilities",
        mock_get_vulnerabilities
    )
    monkeypatch.setattr(
        "services.dependency_service.get_downloads_for_ecosystem",
        mock_get_downloads
    )

    await scan_dependencies(
        {"example-package": "1.0.0"},
        ecosystem=ecosystem
    )

    assert captured["ecosystem"] == expected

@pytest.mark.asyncio
async def test_scan_dependencies_handles_download_failure(monkeypatch):
    async def mock_get_package_version(
        ecosystem,
        package_name,
        version_spec
    ):
        return {
            "name": package_name,
            "version": "1.0.0",
            "repository": {
                "type": "git",
                "url": "https://github.com/test/test"
            },
            "maintainers": [
                {"name": "test"}
            ],
            "time": {
                "modified": "2026-01-01T00:00:00.000Z"
            },
            "dependencies": {}
        }, "1.0.0"

    async def mock_get_vulnerabilities(
        package_name,
        version,
        ecosystem="npm"
    ):
        return []

    async def mock_get_downloads(ecosystem, package_name):
        if package_name == "broken-download-package":
            raise Exception("Download service failed")

        return 1000000

    monkeypatch.setattr(
        "services.dependency_service.get_package_version_for_ecosystem",
        mock_get_package_version
    )

    monkeypatch.setattr(
        "services.dependency_service.get_vulnerabilities",
        mock_get_vulnerabilities
    )

    monkeypatch.setattr(
        "services.dependency_service.get_downloads_for_ecosystem",
        mock_get_downloads
    )

    result = await scan_dependencies({
        "lodash": "1.0.0",
        "broken-download-package": "1.0.0"
    })

    assert len(result) == 2

    successful_dependency = result[0]
    affected_dependency = result[1]

    assert successful_dependency["name"] == "lodash"
    assert successful_dependency["popularity_score"] is not None

    assert affected_dependency["name"] == "broken-download-package"
    assert affected_dependency["risk"] == "safe"
    assert affected_dependency["downloads"] is None
    assert affected_dependency["popularity_score"] is None
    assert "error" not in affected_dependency



@pytest.mark.asyncio
async def test_transitive_analysis_detects_vulnerable_dependency(monkeypatch):
    from services.dependency_service import scan_dependencies_with_graph

    graph = {
        "roots": ["npm:direct-package@1.0.0"],
        "nodes": {
            "npm:direct-package@1.0.0": {
                "name": "direct-package",
                "version": "1.0.0",
                "ecosystem": "npm",
                "dependencies": ["transitive-package"]
            },
            "npm:transitive-package@2.0.0": {
                "name": "transitive-package",
                "version": "2.0.0",
                "ecosystem": "npm",
                "dependencies": []
            }
        },
        "unresolved": [],
        "metrics": {}
    }

    async def mock_build(self, dependencies, ecosystem="npm"):
        return graph

    async def mock_get_package_version(ecosystem, package_name, version_spec):
        return {
            "name": package_name,
            "repository": "https://example.com/repo",
            "maintainers": [{"name": "test"}],
            "dependencies": {}
        }, "1.0.0" if package_name == "direct-package" else "2.0.0"

    async def mock_vulnerabilities(package_name, version, ecosystem="npm"):
        if package_name == "transitive-package":
            return [{
                "id": "TRANSITIVE-CRITICAL-001",
                "severity": "critical",
                "summary": "Critical transitive vulnerability"
            }]
        return []

    async def mock_downloads(ecosystem, package_name):
        return 1000

    monkeypatch.setattr(
        "services.dependency_service.DependencyGraphResolver.build",
        mock_build
    )
    monkeypatch.setattr(
        "services.dependency_service.get_package_version_for_ecosystem",
        mock_get_package_version
    )
    monkeypatch.setattr(
        "services.dependency_service.get_vulnerabilities",
        mock_vulnerabilities
    )
    monkeypatch.setattr(
        "services.dependency_service.get_downloads_for_ecosystem",
        mock_downloads
    )

    result = await scan_dependencies_with_graph({
        "direct-package": "1.0.0"
    })

    transitive = result["transitive_analysis"]
    assert transitive["scanned_dependencies"] == 1
    assert transitive["total_vulnerabilities"] == 1
    assert transitive["severity"]["critical"] == 1
    assert transitive["dependencies"][0]["name"] == "transitive-package"
    assert transitive["dependencies"][0]["risk"] == "critical"


@pytest.mark.asyncio
async def test_transitive_analysis_deduplicates_package_versions(monkeypatch):
    from services.dependency_service import scan_dependencies_with_graph

    graph = {
        "roots": ["npm:direct-package@1.0.0"],
        "nodes": {
            "npm:direct-package@1.0.0": {
                "name": "direct-package",
                "version": "1.0.0",
                "ecosystem": "npm",
                "dependencies": ["shared-package"]
            },
            "npm:shared-package@2.0.0": {
                "name": "shared-package",
                "version": "2.0.0",
                "ecosystem": "npm",
                "dependencies": []
            },
            "npm:shared-package-alias@2.0.0": {
                "name": "shared-package",
                "version": "2.0.0",
                "ecosystem": "npm",
                "dependencies": []
            }
        },
        "unresolved": [],
        "metrics": {}
    }
    vulnerability_calls = []

    async def mock_build(self, dependencies, ecosystem="npm"):
        return graph

    async def mock_get_package_version(ecosystem, package_name, version_spec):
        return {
            "name": package_name,
            "repository": "https://example.com/repo",
            "maintainers": [{"name": "test"}],
            "dependencies": {}
        }, "1.0.0" if package_name == "direct-package" else "2.0.0"

    async def mock_vulnerabilities(package_name, version, ecosystem="npm"):
        vulnerability_calls.append((package_name, version, ecosystem))
        return []

    async def mock_downloads(ecosystem, package_name):
        return 1000

    monkeypatch.setattr(
        "services.dependency_service.DependencyGraphResolver.build",
        mock_build
    )
    monkeypatch.setattr(
        "services.dependency_service.get_package_version_for_ecosystem",
        mock_get_package_version
    )
    monkeypatch.setattr(
        "services.dependency_service.get_vulnerabilities",
        mock_vulnerabilities
    )
    monkeypatch.setattr(
        "services.dependency_service.get_downloads_for_ecosystem",
        mock_downloads
    )

    result = await scan_dependencies_with_graph({
        "direct-package": "1.0.0"
    })

    shared_calls = [
        call for call in vulnerability_calls
        if call[0] == "shared-package"
    ]
    assert len(shared_calls) == 1
    assert result["transitive_analysis"]["scanned_dependencies"] == 1


@pytest.mark.asyncio
async def test_transitive_severity_is_separate_from_direct_results(monkeypatch):
    from services.dependency_service import scan_dependencies_with_graph

    graph = {
        "roots": ["npm:direct-package@1.0.0"],
        "nodes": {
            "npm:direct-package@1.0.0": {
                "name": "direct-package",
                "version": "1.0.0",
                "ecosystem": "npm",
                "dependencies": ["transitive-package"]
            },
            "npm:transitive-package@2.0.0": {
                "name": "transitive-package",
                "version": "2.0.0",
                "ecosystem": "npm",
                "dependencies": []
            }
        },
        "unresolved": [],
        "metrics": {}
    }

    async def mock_build(self, dependencies, ecosystem="npm"):
        return graph

    async def mock_get_package_version(ecosystem, package_name, version_spec):
        return {
            "name": package_name,
            "repository": "https://example.com/repo",
            "maintainers": [{"name": "test"}],
            "dependencies": {}
        }, "1.0.0" if package_name == "direct-package" else "2.0.0"

    async def mock_vulnerabilities(package_name, version, ecosystem="npm"):
        if package_name == "direct-package":
            return [{
                "id": "DIRECT-HIGH-001",
                "severity": "high",
                "summary": "Direct vulnerability"
            }]
        return [{
            "id": "TRANSITIVE-CRITICAL-001",
            "severity": "critical",
            "summary": "Transitive vulnerability"
        }]

    async def mock_downloads(ecosystem, package_name):
        return 1000

    monkeypatch.setattr(
        "services.dependency_service.DependencyGraphResolver.build",
        mock_build
    )
    monkeypatch.setattr(
        "services.dependency_service.get_package_version_for_ecosystem",
        mock_get_package_version
    )
    monkeypatch.setattr(
        "services.dependency_service.get_vulnerabilities",
        mock_vulnerabilities
    )
    monkeypatch.setattr(
        "services.dependency_service.get_downloads_for_ecosystem",
        mock_downloads
    )

    result = await scan_dependencies_with_graph({
        "direct-package": "1.0.0"
    })

    assert result["dependencies"][0]["high"] == 1
    assert result["dependencies"][0]["critical"] == 0
    assert result["transitive_analysis"]["severity"]["critical"] == 1
    assert result["transitive_analysis"]["severity"]["high"] == 0


@pytest.mark.asyncio
async def test_real_resolver_feeds_transitive_nodes_into_vulnerability_scan(
    monkeypatch
):
    from services.dependency_service import scan_dependencies_with_graph

    metadata = {
        "app-a": {
            "version": "1.0.0",
            "dependencies": {"app-b": "2.0.0"},
            "repository": "https://example.com/app-a",
            "maintainers": [{"name": "test"}],
            "time": {}
        },
        "app-b": {
            "version": "2.0.0",
            "dependencies": {"app-c": "3.0.0"},
            "repository": "https://example.com/app-b",
            "maintainers": [{"name": "test"}],
            "time": {}
        },
        "app-c": {
            "version": "3.0.0",
            "dependencies": {},
            "repository": "https://example.com/app-c",
            "maintainers": [{"name": "test"}],
            "time": {}
        }
    }
    osv_calls = []

    async def mock_get_package_version(ecosystem, package_name, version_spec):
        package = metadata.get(package_name)
        if package is None:
            return None, None
        return package, package["version"]

    async def mock_get_vulnerabilities(package_name, version, ecosystem="npm"):
        osv_calls.append((package_name, version, ecosystem))
        if package_name == "app-c" and version == "3.0.0":
            return [{
                "id": "APP-C-CRITICAL-001",
                "summary": "Critical vulnerability in transitive dependency",
                "severity": "critical"
            }]
        return []

    async def mock_downloads(ecosystem, package_name):
        return 1000

    monkeypatch.setattr(
        "services.dependency_graph_service.get_package_version_for_ecosystem",
        mock_get_package_version
    )
    monkeypatch.setattr(
        "services.dependency_service.get_package_version_for_ecosystem",
        mock_get_package_version
    )
    monkeypatch.setattr(
        "services.dependency_service.get_vulnerabilities",
        mock_get_vulnerabilities
    )
    monkeypatch.setattr(
        "services.dependency_service.get_downloads_for_ecosystem",
        mock_downloads
    )

    result = await scan_dependencies_with_graph({"app-a": "1.0.0"})

    graph = result["dependency_graph"]
    assert len(graph["nodes"]) == 3
    assert graph["unresolved"] == []

    transitive = result["transitive_analysis"]
    assert transitive["scanned_dependencies"] == 2
    assert transitive["total_vulnerabilities"] == 1
    assert transitive["severity"]["critical"] == 1

    transitive_names = {
        dependency["name"]
        for dependency in transitive["dependencies"]
    }
    assert transitive_names == {"app-b", "app-c"}
    assert ("app-c", "3.0.0", "npm") in osv_calls

    # The direct result remains separate from transitive findings.
    assert len(result["dependencies"]) == 1
    assert result["dependencies"][0]["name"] == "app-a"
    assert result["dependencies"][0]["critical"] == 0

@pytest.mark.asyncio
async def test_existing_graph_affects_dependency_health_score(monkeypatch):
    import services.dependency_service as service

    async def mock_get_package(ecosystem, name, version):
        return {
            "repository": "https://github.com/example/demo",
            "maintainers": [{"name": "demo"}],
            "dependencies": {}
        }, "1.0.0"

    async def mock_get_vulnerabilities(name, version, ecosystem="npm"):
        return []

    async def mock_get_downloads(ecosystem, name):
        return 1000

    monkeypatch.setattr(service, "get_package_version_for_ecosystem", mock_get_package)
    monkeypatch.setattr(service, "get_vulnerabilities", mock_get_vulnerabilities)
    monkeypatch.setattr(service, "get_downloads_for_ecosystem", mock_get_downloads)
    monkeypatch.setattr(service, "analyze_scripts", lambda package: [])
    monkeypatch.setattr(service, "calculate_script_security_score", lambda scripts: 100)

    dependencies = {"demo": "1.0.0"}

    graph_without_cycle = {
        "nodes": {
            "demo@1.0.0": {"name": "demo", "version": "1.0.0"}
        },
        "metrics": {
            "demo@1.0.0": {
                "bfs": ["demo@1.0.0"],
                "depth": 1,
                "width": 1,
                "has_cycle": False
            }
        },
        "unresolved": []
    }

    graph_with_cycle = {
        "nodes": {
            "demo@1.0.0": {"name": "demo", "version": "1.0.0"}
        },
        "metrics": {
            "demo@1.0.0": {
                "bfs": ["demo@1.0.0"],
                "depth": 1,
                "width": 1,
                "has_cycle": True
            }
        },
        "unresolved": []
    }

    normal_result = await scan_dependencies_with_existing_graph(
        dependencies,
        graph_without_cycle
    )

    cycle_result = await scan_dependencies_with_existing_graph(
        dependencies,
        graph_with_cycle
    )

    assert normal_result[0]["dependency_health_score"] > cycle_result[0]["dependency_health_score"]
    assert normal_result[0]["trust_score"] > cycle_result[0]["trust_score"]