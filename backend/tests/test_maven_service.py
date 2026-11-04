import pytest
from services.maven_service import (
    get_package_version,
    _maven_version_key,
    _is_stable_version,
    _parse_pom_dependencies,
    _get_maven_versions
)
from unittest.mock import AsyncMock
from services.maven_service import _get_maven_release_history


@pytest.mark.asyncio
async def test_maven_package_not_found(monkeypatch):
    class MockResponse:
        status_code = 404
        text = ""

        def raise_for_status(self):
            pass

        def json(self):
            return {
                "response": {
                    "docs": []
                }
            }

    class MockClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

        async def get(self, *args, **kwargs):
            return MockResponse()

    monkeypatch.setattr(
        "services.maven_service.httpx.AsyncClient",
        MockClient
    )

    package, version = await get_package_version(
        "org.example:missing-package",
        "latest"
    )

    assert package is None
    assert version is None


@pytest.mark.asyncio
async def test_maven_rejects_invalid_package_name():
    with pytest.raises(ValueError):
        await get_package_version(
            "missing-group-or-artifact",
            "latest"
        )

def test_maven_version_key_orders_numeric_versions():
    versions = ["2.9.0", "2.10.0", "2.11.0"]

    assert sorted(
        versions,
        key=_maven_version_key
    ) == ["2.9.0", "2.10.0", "2.11.0"]


def test_maven_stable_version_detection():
    assert _is_stable_version("1.0.0")
    assert not _is_stable_version("1.0.0-alpha")
    assert not _is_stable_version("1.0.0-SNAPSHOT")

def test_parse_pom_dependencies():
    pom = """
    <project xmlns="http://maven.apache.org/POM/4.0.0">
        <dependencies>
            <dependency>
                <groupId>org.example</groupId>
                <artifactId>library-a</artifactId>
                <version>1.2.0</version>
            </dependency>
            <dependency>
                <groupId>org.example</groupId>
                <artifactId>library-test</artifactId>
                <version>2.0.0</version>
                <scope>test</scope>
            </dependency>
        </dependencies>
    </project>
    """

    dependencies = _parse_pom_dependencies(pom)

    assert dependencies == {
        "org.example:library-a": "1.2.0"
    }

@pytest.mark.asyncio
async def test_maven_package_version_reports_unresolved_dependencies(monkeypatch):
    pom_content = """
    <project xmlns="http://maven.apache.org/POM/4.0.0">
        <description>Example Maven package</description>
        <dependencies>
            <dependency>
                <groupId>org.example</groupId>
                <artifactId>known-library</artifactId>
                <version>1.2.0</version>
            </dependency>
            <dependency>
                <groupId>org.example</groupId>
                <artifactId>unknown-library</artifactId>
                <version>${unresolved.version}</version>
            </dependency>
            <dependency>
                <groupId>org.example</groupId>
                <artifactId>missing-version-library</artifactId>
            </dependency>
        </dependencies>
    </project>
    """

    class MockResponse:
        status_code = 200
        text = pom_content

    class MockClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

        async def get(self, url, **kwargs):
            return MockResponse()

    monkeypatch.setattr(
        "services.maven_service.httpx.AsyncClient",
        MockClient
    )

    package, version = await get_package_version(
        "org.example:example-library",
        "1.2.0"
    )

    assert version == "1.2.0"
    assert package["dependencies"] == {
        "org.example:known-library": "1.2.0"
    }
    assert package["unresolved_dependencies"] == [
        {
            "group_id": "org.example",
            "artifact_id": "unknown-library",
            "dependency": "org.example:unknown-library",
            "reason": "version_missing_or_unresolved"
        },
        {
            "group_id": "org.example",
            "artifact_id": "missing-version-library",
            "dependency": "org.example:missing-version-library",
            "reason": "version_missing_or_unresolved"
        }
    ]


@pytest.mark.asyncio
async def test_get_maven_versions(monkeypatch):
    class MockResponse:
        status_code = 200
        text = """
        <metadata>
            <versioning>
                <versions>
                    <version>1.0.0</version>
                    <version>1.1.0</version>
                    <version>2.0.0</version>
                </versions>
            </versioning>
        </metadata>
        """

        def raise_for_status(self):
            pass

    class MockClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

        async def get(self, url, **kwargs):
            assert url.endswith(
                "/org/example/library-a/maven-metadata.xml"
            )
            return MockResponse()

    monkeypatch.setattr(
        "services.maven_service.httpx.AsyncClient",
        MockClient
    )

    versions = await _get_maven_versions(
        "org.example",
        "library-a"
    )

    assert versions == ["1.0.0", "1.1.0", "2.0.0"]


@pytest.mark.asyncio
async def test_get_maven_versions_not_found(monkeypatch):
    class MockResponse:
        status_code = 404

    class MockClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

        async def get(self, url, **kwargs):
            return MockResponse()

    monkeypatch.setattr(
        "services.maven_service.httpx.AsyncClient",
        MockClient
    )

    versions = await _get_maven_versions(
        "org.example",
        "missing-library"
    )

    assert versions == []

def test_parse_pom_dependencies_includes_compile_dependencies():
    pom = """
    <project xmlns="http://maven.apache.org/POM/4.0.0">
        <dependencies>
            <dependency>
                <groupId>org.example</groupId>
                <artifactId>library-a</artifactId>
                <version>1.2.0</version>
            </dependency>
            <dependency>
                <groupId>org.example</groupId>
                <artifactId>library-b</artifactId>
                <version>2.0.0</version>
                <scope>compile</scope>
            </dependency>
            <dependency>
                <groupId>org.example</groupId>
                <artifactId>library-test</artifactId>
                <version>3.0.0</version>
                <scope>test</scope>
            </dependency>
        </dependencies>
    </project>
    """

    dependencies = _parse_pom_dependencies(pom)

    assert dependencies == {
        "org.example:library-a": "1.2.0",
        "org.example:library-b": "2.0.0"
    }

def test_parse_pom_dependencies_resolves_properties():
    pom = """
    <project xmlns="http://maven.apache.org/POM/4.0.0">
        <properties>
            <spring.version>6.2.0</spring.version>
        </properties>

        <dependencies>
            <dependency>
                <groupId>org.springframework</groupId>
                <artifactId>spring-core</artifactId>
                <version>${spring.version}</version>
            </dependency>
        </dependencies>
    </project>
    """

    dependencies = _parse_pom_dependencies(pom)

    assert dependencies == {
        "org.springframework:spring-core": "6.2.0"
    }

def test_parse_pom_dependencies_resolves_dependency_management():
    pom = """
    <project xmlns="http://maven.apache.org/POM/4.0.0">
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

    dependencies = _parse_pom_dependencies(pom)

    assert dependencies == {
        "org.springframework:spring-core": "6.2.0"
    }

@pytest.mark.asyncio
async def test_fetch_parent_pom(monkeypatch):
    from services.maven_service import _fetch_parent_pom

    parent_pom = """
    <project xmlns="http://maven.apache.org/POM/4.0.0">
        <modelVersion>4.0.0</modelVersion>
        <groupId>com.example</groupId>
        <artifactId>parent-project</artifactId>
        <version>1.0.0</version>
    </project>
    """

    class MockResponse:
        status_code = 200
        text = parent_pom

        def raise_for_status(self):
            pass

    class MockClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

        async def get(self, url, **kwargs):
            assert url.endswith(
                "/com/example/parent-project/1.0.0/"
                "parent-project-1.0.0.pom"
            )
            return MockResponse()

    monkeypatch.setattr(
        "services.maven_service.httpx.AsyncClient",
        MockClient
    )

    result = await _fetch_parent_pom(
        "com.example",
        "parent-project",
        "1.0.0"
    )

    assert result == parent_pom

@pytest.mark.asyncio
async def test_fetch_parent_pom_returns_none_on_404(monkeypatch):
    from services import maven_service

    class FakeResponse:
        status_code = 404

    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

        async def get(self, url):
            return FakeResponse()

    monkeypatch.setattr(
        maven_service.httpx,
        "AsyncClient",
        FakeClient,
    )

    result = await maven_service._fetch_parent_pom(
        "com.example",
        "missing-parent",
        "1.0.0",
    )

    assert result is None

@pytest.mark.asyncio
async def test_fetch_parent_pom_returns_none_on_timeout(monkeypatch):
    import httpx
    from services import maven_service

    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

        async def get(self, url):
            request = httpx.Request("GET", url)
            raise httpx.TimeoutException(
                "Request timed out",
                request=request,
            )

    monkeypatch.setattr(
        maven_service.httpx,
        "AsyncClient",
        FakeClient,
    )

    result = await maven_service._fetch_parent_pom(
        "com.example",
        "parent-project",
        "1.0.0",
    )

    assert result is None

@pytest.mark.asyncio
async def test_fetch_parent_pom_returns_none_on_connection_error(
    monkeypatch,
):
    import httpx
    from services import maven_service

    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

        async def get(self, url):
            request = httpx.Request("GET", url)
            raise httpx.ConnectError(
                "Connection failed",
                request=request,
            )

    monkeypatch.setattr(
        maven_service.httpx,
        "AsyncClient",
        FakeClient,
    )

    result = await maven_service._fetch_parent_pom(
        "com.example",
        "parent-project",
        "1.0.0",
    )

    assert result is None

@pytest.mark.asyncio
async def test_parent_pom_provides_managed_dependency_version(monkeypatch):
    from services.maven_service import _resolve_parent_dependencies

    parent_pom = """
    <project xmlns="http://maven.apache.org/POM/4.0.0">
        <modelVersion>4.0.0</modelVersion>
        <groupId>com.example</groupId>
        <artifactId>parent-project</artifactId>
        <version>1.0.0</version>

        <properties>
            <spring.version>6.2.0</spring.version>
        </properties>

        <dependencyManagement>
            <dependencies>
                <dependency>
                    <groupId>org.springframework</groupId>
                    <artifactId>spring-core</artifactId>
                    <version>${spring.version}</version>
                </dependency>
            </dependencies>
        </dependencyManagement>
    </project>
    """

    async def mock_fetch_parent_pom(group_id, artifact_id, version):
        assert group_id == "com.example"
        assert artifact_id == "parent-project"
        assert version == "1.0.0"
        return parent_pom

    monkeypatch.setattr(
        "services.maven_service._fetch_parent_pom",
        mock_fetch_parent_pom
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

    dependencies = await _resolve_parent_dependencies(child_pom)

    assert dependencies == {
        "org.springframework:spring-core": "6.2.0"
    }

@pytest.mark.asyncio
async def test_grandparent_pom_provides_managed_dependency_version(
    monkeypatch,
):
    from services import maven_service

    child_pom = """
    <project>
        <modelVersion>4.0.0</modelVersion>

        <parent>
            <groupId>com.example</groupId>
            <artifactId>parent-project</artifactId>
            <version>2.0.0</version>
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

    parent_pom = """
    <project>
        <modelVersion>4.0.0</modelVersion>

        <parent>
            <groupId>com.example</groupId>
            <artifactId>grandparent-project</artifactId>
            <version>1.0.0</version>
        </parent>

        <groupId>com.example</groupId>
        <artifactId>parent-project</artifactId>
        <version>2.0.0</version>
    </project>
    """

    grandparent_pom = """
    <project>
        <modelVersion>4.0.0</modelVersion>

        <groupId>com.example</groupId>
        <artifactId>grandparent-project</artifactId>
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
    </project>
    """

    pom_map = {
        (
            "com.example",
            "parent-project",
            "2.0.0",
        ): parent_pom,
        (
            "com.example",
            "grandparent-project",
            "1.0.0",
        ): grandparent_pom,
    }

    async def fake_fetch_parent_pom(
        group_id,
        artifact_id,
        version,
    ):
        return pom_map.get(
            (group_id, artifact_id, version)
        )

    monkeypatch.setattr(
        maven_service,
        "_fetch_parent_pom",
        fake_fetch_parent_pom,
    )

    result = await maven_service._resolve_parent_dependencies(
        child_pom
    )

    assert result[
        "org.springframework:spring-core"
    ] == "6.2.0"

def test_explicit_dependency_version_overrides_managed_version():
    from services.maven_service import _parse_pom_dependencies

    pom = """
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
                    <version>6.2.0</version>
                </dependency>
            </dependencies>
        </dependencyManagement>

        <dependencies>
            <dependency>
                <groupId>org.springframework</groupId>
                <artifactId>spring-core</artifactId>
                <version>6.3.0</version>
            </dependency>
        </dependencies>
    </project>
    """

    result = _parse_pom_dependencies(pom)

    assert result["org.springframework:spring-core"] == "6.3.0"

def test_parse_pom_dependencies_reports_unresolved_versions():
    from services.maven_service import _parse_pom_dependencies

    pom = """
    <project>
        <modelVersion>4.0.0</modelVersion>

        <dependencies>
            <dependency>
                <groupId>org.example</groupId>
                <artifactId>known-library</artifactId>
                <version>1.2.0</version>
            </dependency>
            <dependency>
                <groupId>org.example</groupId>
                <artifactId>unknown-library</artifactId>
                <version>${unresolved.version}</version>
            </dependency>
            <dependency>
                <groupId>org.example</groupId>
                <artifactId>missing-version-library</artifactId>
            </dependency>
        </dependencies>
    </project>
    """

    dependencies = _parse_pom_dependencies(pom)

    assert dependencies == {
        "org.example:known-library": "1.2.0"
    }

def test_get_unresolved_pom_dependencies_reports_missing_versions():
    from services.maven_service import (
        _get_unresolved_pom_dependencies
    )

    pom = """
    <project>
        <modelVersion>4.0.0</modelVersion>
        <dependencies>
            <dependency>
                <groupId>org.example</groupId>
                <artifactId>known-library</artifactId>
                <version>1.2.0</version>
            </dependency>
            <dependency>
                <groupId>org.example</groupId>
                <artifactId>unknown-library</artifactId>
                <version>${unresolved.version}</version>
            </dependency>
            <dependency>
                <groupId>org.example</groupId>
                <artifactId>missing-version-library</artifactId>
            </dependency>
        </dependencies>
    </project>
    """

    unresolved = _get_unresolved_pom_dependencies(pom)

    assert unresolved == [
        {
            "group_id": "org.example",
            "artifact_id": "unknown-library",
            "dependency": "org.example:unknown-library",
            "reason": "version_missing_or_unresolved"
        },
        {
            "group_id": "org.example",
            "artifact_id": "missing-version-library",
            "dependency": "org.example:missing-version-library",
            "reason": "version_missing_or_unresolved"
        }
    ]

@pytest.mark.asyncio
async def test_maven_package_version_resolves_parent_managed_dependencies(monkeypatch):
    from services import maven_service

    pom_content = """
    <project xmlns="http://maven.apache.org/POM/4.0.0">
        <description>Example Maven package</description>
        <parent>
            <groupId>com.example</groupId>
            <artifactId>parent-project</artifactId>
            <version>1.0.0</version>
        </parent>
        <artifactId>example-library</artifactId>
        <dependencies>
            <dependency>
                <groupId>org.example</groupId>
                <artifactId>managed-library</artifactId>
            </dependency>
        </dependencies>
    </project>
    """

    async def mock_resolve_parent_dependencies(content):
        return {"org.example:managed-library": "2.4.0"}

    class MockResponse:
        status_code = 200
        text = pom_content

    class MockClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

        async def get(self, url, **kwargs):
            return MockResponse()

    monkeypatch.setattr(
        maven_service,
        "_resolve_parent_dependencies",
        mock_resolve_parent_dependencies
    )
    monkeypatch.setattr(
        maven_service.httpx,
        "AsyncClient",
        MockClient
    )

    package, version = await maven_service.get_package_version(
        "org.example:example-library",
        "1.0.0"
    )

    assert version == "1.0.0"
    assert package["dependencies"] == {
        "org.example:managed-library": "2.4.0"
    }
    assert package["unresolved_dependencies"] == []

@pytest.mark.asyncio
async def test_maven_package_version_resolves_imported_bom(monkeypatch):
    from services import maven_service

    pom_content = """
    <project xmlns="http://maven.apache.org/POM/4.0.0">
        <dependencyManagement>
            <dependencies>
                <dependency>
                    <groupId>com.example</groupId>
                    <artifactId>example-bom</artifactId>
                    <version>3.1.0</version>
                    <type>pom</type>
                    <scope>import</scope>
                </dependency>
            </dependencies>
        </dependencyManagement>
        <dependencies>
            <dependency>
                <groupId>org.example</groupId>
                <artifactId>managed-library</artifactId>
            </dependency>
        </dependencies>
    </project>
    """

    bom_content = """
    <project xmlns="http://maven.apache.org/POM/4.0.0">
        <dependencyManagement>
            <dependencies>
                <dependency>
                    <groupId>org.example</groupId>
                    <artifactId>managed-library</artifactId>
                    <version>4.2.0</version>
                </dependency>
            </dependencies>
        </dependencyManagement>
    </project>
    """

    class MockResponse:
        def __init__(self, text):
            self.status_code = 200
            self.text = text

    class MockClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

        async def get(self, url, **kwargs):
            if url.endswith("example-library-1.0.0.pom"):
                return MockResponse(pom_content)
            if url.endswith("example-bom-3.1.0.pom"):
                return MockResponse(bom_content)
            return MockResponse("<project/>")

    monkeypatch.setattr(
        maven_service.httpx,
        "AsyncClient",
        MockClient
    )

    package, version = await maven_service.get_package_version(
        "org.example:example-library",
        "1.0.0"
    )

    assert version == "1.0.0"
    assert package["dependencies"] == {
        "org.example:managed-library": "4.2.0"
    }
    assert package["unresolved_dependencies"] == []

@pytest.mark.asyncio
async def test_get_maven_release_history(monkeypatch):
    class MockResponse:
        def raise_for_status(self):
            pass

        def json(self):
            return {
                "response": {
                    "docs": [
                        {
                            "v": "1.0.0",
                            "timestamp": 1700000000000
                        },
                        {
                            "v": "2.0.0",
                            "timestamp": 1800000000000
                        },
                        {
                            "v": "3.0.0-beta",
                            "timestamp": 1850000000000
                        },
                        {
                            "v": "invalid-date",
                            "timestamp": None
                        }
                    ]
                }
            }

    class MockClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

        async def get(self, url, **kwargs):
            assert url == MAVEN_SEARCH_URL
            return MockResponse()

    from services.maven_service import MAVEN_SEARCH_URL

    monkeypatch.setattr(
        "services.maven_service.httpx.AsyncClient",
        MockClient
    )

    releases, available = await _get_maven_release_history(
        "org.example",
        "library-a"
    )

    assert available is True
    assert len(releases) == 2
    assert releases[0]["version"] == "1.0.0"
    assert releases[1]["version"] == "2.0.0"
    assert releases[0]["published_at"].endswith("Z")
    assert releases[1]["published_at"].endswith("Z")


@pytest.mark.asyncio
async def test_get_maven_release_history_api_failure(monkeypatch):
    class MockClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

        async def get(self, url, **kwargs):
            raise httpx.ConnectError("Connection failed")

    import httpx

    monkeypatch.setattr(
        "services.maven_service.httpx.AsyncClient",
        MockClient
    )

    with pytest.raises(httpx.ConnectError):
        await _get_maven_release_history(
            "org.example",
            "library-a"
        )