import pytest
from services.maven_service import (
    get_package_version,
    _maven_version_key,
    _is_stable_version
)


@pytest.mark.asyncio
async def test_maven_package_not_found(monkeypatch):
    class MockResponse:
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