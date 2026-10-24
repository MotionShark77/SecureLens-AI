import pytest

from services.dependency_graph_service import (
    DependencyGraphResolver
)


@pytest.mark.asyncio
async def test_resolver_builds_transitive_graph(monkeypatch):
    async def mock_get_package_version(
        ecosystem,
        package_name,
        version_spec
    ):
        packages = {
            "app-a": {
                "version": "1.0.0",
                "dependencies": {"app-b": "2.0.0"}
            },
            "app-b": {
                "version": "2.0.0",
                "dependencies": {"app-c": "3.0.0"}
            },
            "app-c": {
                "version": "3.0.0",
                "dependencies": {}
            }
        }

        package = packages.get(package_name)

        if package is None:
            return None, None

        return package, package["version"]

    monkeypatch.setattr(
        "services.dependency_graph_service."
        "get_package_version_for_ecosystem",
        mock_get_package_version
    )

    resolver = DependencyGraphResolver()

    result = await resolver.build(
        {"app-a": "1.0.0"}
    )

    assert len(result["nodes"]) == 3
    assert result["unresolved"] == []

    root = "npm:app-a@1.0.0"
    child = "npm:app-b@2.0.0"
    grandchild = "npm:app-c@3.0.0"

    assert child in resolver.graph.graph[root]
    assert grandchild in resolver.graph.graph[child]


@pytest.mark.asyncio
async def test_resolver_handles_cycles(monkeypatch):
    async def mock_get_package_version(
        ecosystem,
        package_name,
        version_spec
    ):
        packages = {
            "app-a": {
                "version": "1.0.0",
                "dependencies": {"app-b": "1.0.0"}
            },
            "app-b": {
                "version": "1.0.0",
                "dependencies": {"app-a": "1.0.0"}
            }
        }

        package = packages.get(package_name)

        if package is None:
            return None, None

        return package, package["version"]

    monkeypatch.setattr(
        "services.dependency_graph_service."
        "get_package_version_for_ecosystem",
        mock_get_package_version
    )

    resolver = DependencyGraphResolver()

    result = await resolver.build(
        {"app-a": "1.0.0"}
    )

    assert len(result["nodes"]) == 2
    assert result["unresolved"] == []
    assert resolver.graph.has_cycle() is True


@pytest.mark.asyncio
async def test_resolver_records_unavailable_package(monkeypatch):
    async def mock_get_package_version(
        ecosystem,
        package_name,
        version_spec
    ):
        return None, None

    monkeypatch.setattr(
        "services.dependency_graph_service."
        "get_package_version_for_ecosystem",
        mock_get_package_version
    )

    resolver = DependencyGraphResolver()

    result = await resolver.build(
        {"missing-package": "1.0.0"}
    )

    assert result["nodes"] == {}
    assert len(result["unresolved"]) == 1
