import pytest

from services.pypi_service import (
    get_package_version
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
                "author": "Kenneth Reitz"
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
    assert len(package["maintainers"]) == 1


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