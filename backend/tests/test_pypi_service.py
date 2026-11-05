import pytest
import httpx

from services.pypi_service import (
    get_package_version,
    get_downloads
)


@pytest.mark.asyncio
async def test_get_package_version_success(monkeypatch):

    async def mock_get_package(package_name):
        return {
            "info": {
                "name": "requests",
                "version": "2.32.0",
                "summary": "HTTP library",
                "project_urls": {
                    "Repository": "https://github.com/psf/requests"
                },
                "author": "Kenneth Reitz",
                "requires_dist": [
                    "urllib3<3,>=1.21.1",
                    "certifi>=2017.4.17",
                    "idna<4,>=2.5"
                ]
            },
            "releases": {
                "2.31.0": [],
                "2.32.0": []
            }
        }

    monkeypatch.setattr(
        "services.pypi_service.get_package",
        mock_get_package
    )

    package, version = await get_package_version(
        "requests",
        "2.32.0"
    )

    assert package["name"] == "requests"
    assert version == "2.32.0"

    assert package["repository"] == (
        "https://github.com/psf/requests"
    )

    assert package["maintainers"] == []
    assert package["deprecated"] is None

    assert package["maintenance_metadata"] == {
        "repository_available": True,
        "maintainers_available": False,
        "release_history_available": False
    }

    assert "urllib3" in package["dependencies"]
    assert "certifi" in package["dependencies"]
    assert "idna" in package["dependencies"]

    assert package["dependencies"]["urllib3"] == (
        "urllib3<3,>=1.21.1"
    )

@pytest.mark.asyncio
async def test_get_package_version_not_found(monkeypatch):

    async def mock_get_package(package_name):
        return None

    monkeypatch.setattr(
        "services.pypi_service.get_package",
        mock_get_package
    )

    package, version = await get_package_version(
        "unknown-package",
        "1.0.0"
    )

    assert package is None
    assert version is None


@pytest.mark.asyncio
async def test_get_package_version_invalid_version(monkeypatch):

    async def mock_get_package(package_name):
        return {
            "info": {
                "name": "requests",
                "version": "2.32.0"
            },
            "releases": {
                "2.31.0": [],
                "2.32.0": []
            }
        }

    monkeypatch.setattr(
        "services.pypi_service.get_package",
        mock_get_package
    )

    package, version = await get_package_version(
        "requests",
        "9.9.9"
    )

    assert package is None
    assert version is None

@pytest.mark.asyncio
async def test_get_downloads_success(monkeypatch):

    class MockResponse:

        status_code = 200

        def json(self):
            return {
                "data": {
                    "last_month": 1234567
                }
            }

    class MockClient:

        async def __aenter__(self):
            return self

        async def __aexit__(
            self,
            exc_type,
            exc_value,
            traceback
        ):
            pass

        async def get(self, url):
            assert "requests" in url
            return MockResponse()

    monkeypatch.setattr(
        "services.pypi_service.httpx.AsyncClient",
        lambda **kwargs: MockClient()
    )

    from services.pypi_service import get_downloads

    downloads = await get_downloads("requests")

    assert downloads == 1234567

@pytest.mark.asyncio
async def test_get_package_version_extracts_release_timestamp(
    monkeypatch
):
    async def mock_get_package(package_name):
        return {
            "info": {
                "name": "requests",
                "version": "2.32.0",
                "summary": "HTTP library",
                "project_urls": {
                    "Repository": "https://github.com/psf/requests"
                },
                "author": "Kenneth Reitz"
            },
            "releases": {
                "2.32.0": [
                    {
                        "upload_time_iso_8601":
                            "2025-01-15T10:30:00.000Z"
                    }
                ]
            }
        }

    monkeypatch.setattr(
        "services.pypi_service.get_package",
        mock_get_package
    )

    package, version = await get_package_version(
        "requests",
        "2.32.0"
    )

    assert version == "2.32.0"
    assert package["time"]["modified"] == (
        "2025-01-15T10:30:00Z"
    )

@pytest.mark.asyncio
async def test_get_package_version_handles_missing_release_timestamp(
    monkeypatch
):
    async def mock_get_package(package_name):
        return {
            "info": {
                "name": "requests",
                "version": "2.32.0",
                "summary": "HTTP library",
                "project_urls": {},
                "author": "Kenneth Reitz"
            },
            "releases": {
                "2.32.0": [
                    {}
                ]
            }
        }

    monkeypatch.setattr(
        "services.pypi_service.get_package",
        mock_get_package
    )

    package, version = await get_package_version(
        "requests",
        "2.32.0"
    )

    assert version == "2.32.0"
    assert package["time"] == {
        "releases": []
    }

@pytest.mark.asyncio
async def test_get_downloads_success(monkeypatch):
    class MockResponse:
        status_code = 200

        def json(self):
            return {"data": {"last_month": 12345}}

    class MockClient:
        def __init__(self, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

        async def get(self, url):
            assert "requests" in url
            return MockResponse()

    monkeypatch.setattr(
        "services.pypi_service.httpx.AsyncClient",
        MockClient
    )

    result = await get_downloads("requests")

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
        "services.pypi_service.httpx.AsyncClient",
        MockClient
    )

    assert await get_downloads("requests") is None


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
        "services.pypi_service.httpx.AsyncClient",
        MockClient
    )

    assert await get_downloads("requests") is None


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
        "services.pypi_service.httpx.AsyncClient",
        MockClient
    )

    assert await get_downloads("requests") is None


@pytest.mark.asyncio
async def test_get_downloads_invalid_response_structure(monkeypatch):
    class MockResponse:
        status_code = 200

        def json(self):
            return {"data": "invalid"}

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
        "services.pypi_service.httpx.AsyncClient",
        MockClient
    )

    assert await get_downloads("requests") is None

@pytest.mark.asyncio
async def test_get_downloads_negative_count(monkeypatch):
    class MockResponse:
        status_code = 200

        def json(self):
            return {"data": {"last_month": -5}}

    class MockClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

        async def get(self, url):
            return MockResponse()

    monkeypatch.setattr(
        "services.pypi_service.httpx.AsyncClient",
        MockClient
    )

    result = await get_downloads("requests")

    assert result is None