import pytest
from services.npm_service import (
    resolve_npm_version,
    get_package_version,
    get_downloads
)
import httpx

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

def test_dist_tag():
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
        "latest"
    )

    assert result == "4.17.21"

def test_empty_version_spec():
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
        ""
    )

    assert result == "4.17.21"

def test_prerelease_versions_are_ignored():
    package = {
        "dist-tags": {
            "latest": "4.17.20"
        },
        "versions": {
            "4.17.20": {},
            "4.18.0-beta.1": {}
        }
    }

    result = resolve_npm_version(
        package,
        "^4.17.0"
    )

    assert result == "4.17.20"

def test_missing_versions():
    package = {
        "dist-tags": {
            "latest": "4.17.21"
        }
    }

    result = resolve_npm_version(
        package,
        "^4.17.0"
    )

    assert result is None


def test_missing_dist_tags():
    package = {
        "versions": {
            "4.17.20": {},
            "4.17.21": {}
        }
    }

    result = resolve_npm_version(
        package,
        ""
    )

    assert result is None

@pytest.mark.asyncio
async def test_get_package_version_success(monkeypatch):
    async def mock_get_package(package_name):
        return {
            "dist-tags": {
                "latest": "4.17.21"
            },
            "repository": {
                "type": "git",
                "url": "https://github.com/lodash/lodash"
            },
            "maintainers": [
                {"name": "lodash"}
            ],
            "time": {
                "created": "2024-01-01T10:00:00.000Z",
                "modified": "2026-10-20T10:00:00.000Z",
                "4.17.20": "2026-09-01T10:00:00.000Z",
                "4.17.21": "2026-10-20T10:00:00.000Z",
                "4.18.0-beta.1": "2026-10-25T10:00:00.000Z"
            },
            "versions": {
                "4.17.20": {
                    "name": "lodash",
                    "version": "4.17.20"
                },
                "4.17.21": {
                    "name": "lodash",
                    "version": "4.17.21"
                }
            }
        }

    monkeypatch.setattr(
        "services.npm_service.get_package",
        mock_get_package
    )

    package, resolved_version = await get_package_version(
        "lodash",
        "^4.17.0"
    )

    assert resolved_version == "4.17.21"
    assert package["name"] == "lodash"
    assert package["version"] == "4.17.21"
    assert package["repository"]["url"] == "https://github.com/lodash/lodash"
    assert len(package["maintainers"]) == 1
    assert package["time"]["modified"] == "2026-10-20T10:00:00.000Z"
    assert package["maintenance_metadata"]["repository_available"] is True
    assert package["maintenance_metadata"]["maintainers_available"] is True
    assert package["maintenance_metadata"]["release_history_available"] is True

    assert len(package["time"]["releases"]) == 2
    assert package["time"]["releases"][-1]["version"] == "4.17.21"

@pytest.mark.asyncio
@pytest.mark.parametrize(
    "repository,maintainers,time,expected",
    [
        (
            None,
            [{"name": "lodash"}],
            {
                "created": "2024-01-01T10:00:00.000Z",
                "modified": "2026-10-20T10:00:00.000Z",
                "4.17.21": "2026-10-20T10:00:00.000Z"
            },
            {
                "repository_available": False,
                "maintainers_available": True,
                "release_history_available": True
            }
        ),
        (
            {"type": "git", "url": "https://github.com/lodash/lodash"},
            [],
            {
                "created": "2024-01-01T10:00:00.000Z",
                "modified": "2026-10-20T10:00:00.000Z",
                "4.17.21": "2026-10-20T10:00:00.000Z"
            },
            {
                "repository_available": True,
                "maintainers_available": False,
                "release_history_available": True
            }
        ),
        (
            {"type": "git", "url": "https://github.com/lodash/lodash"},
            [{"name": "lodash"}],
            {
                "created": "2024-01-01T10:00:00.000Z",
                "modified": "2026-10-20T10:00:00.000Z"
            },
            {
                "repository_available": True,
                "maintainers_available": True,
                "release_history_available": False
            }
        )
    ]
)
async def test_maintenance_metadata_availability(
    monkeypatch,
    repository,
    maintainers,
    time,
    expected
):
    async def mock_get_package(package_name):
        return {
            "dist-tags": {"latest": "4.17.21"},
            "repository": repository,
            "maintainers": maintainers,
            "time": time,
            "versions": {
                "4.17.21": {
                    "name": "lodash",
                    "version": "4.17.21"
                }
            }
        }

    monkeypatch.setattr(
        "services.npm_service.get_package",
        mock_get_package
    )

    package, resolved_version = await get_package_version(
        "lodash",
        "latest"
    )

    assert resolved_version == "4.17.21"
    assert package["maintenance_metadata"] == expected

@pytest.mark.asyncio
async def test_get_package_version_not_found(monkeypatch):
    async def mock_get_package(package_name):
        return None

    monkeypatch.setattr(
        "services.npm_service.get_package",
        mock_get_package
    )

    package, resolved_version = await get_package_version(
        "nonexistent-package",
        "1.0.0"
    )

    assert package is None
    assert resolved_version is None

@pytest.mark.asyncio
async def test_get_downloads_success(monkeypatch):
    class MockResponse:
        status_code = 200

        def json(self):
            return {"downloads": 12345}

    class MockClient:
        def __init__(self, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

        async def get(self, url):
            assert "lodash" in url
            return MockResponse()

    monkeypatch.setattr(
        "services.npm_service.httpx.AsyncClient",
        MockClient
    )

    result = await get_downloads("lodash")

    assert result == 12345


@pytest.mark.asyncio
async def test_get_downloads_http_error(monkeypatch):
    class MockResponse:
        status_code = 503

    class MockClient:
        def __init__(self, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

        async def get(self, url):
            return MockResponse()

    monkeypatch.setattr(
        "services.npm_service.httpx.AsyncClient",
        MockClient
    )

    result = await get_downloads("lodash")

    assert result is None


@pytest.mark.asyncio
async def test_get_downloads_network_error(monkeypatch):
    class MockClient:
        def __init__(self, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

        async def get(self, url):
            raise httpx.TimeoutException("Request timed out")

    monkeypatch.setattr(
        "services.npm_service.httpx.AsyncClient",
        MockClient
    )

    result = await get_downloads("lodash")

    assert result is None


@pytest.mark.asyncio
async def test_get_downloads_invalid_json(monkeypatch):
    class MockResponse:
        status_code = 200

        def json(self):
            raise ValueError("Invalid JSON")

    class MockClient:
        def __init__(self, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

        async def get(self, url):
            return MockResponse()

    monkeypatch.setattr(
        "services.npm_service.httpx.AsyncClient",
        MockClient
    )

    result = await get_downloads("lodash")

    assert result is None


@pytest.mark.asyncio
async def test_get_downloads_invalid_count(monkeypatch):
    class MockResponse:
        status_code = 200

        def json(self):
            return {"downloads": "unknown"}

    class MockClient:
        def __init__(self, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

        async def get(self, url):
            return MockResponse()

    monkeypatch.setattr(
        "services.npm_service.httpx.AsyncClient",
        MockClient
    )

    result = await get_downloads("lodash")

    assert result is None

@pytest.mark.asyncio
async def test_get_downloads_negative_count(monkeypatch):
    class MockResponse:
        status_code = 200

        def json(self):
            return {"downloads": -5}

    class MockClient:
        def __init__(self, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

        async def get(self, url):
            return MockResponse()

    monkeypatch.setattr(
        "services.npm_service.httpx.AsyncClient",
        MockClient
    )

    result = await get_downloads("lodash")

    assert result is None
