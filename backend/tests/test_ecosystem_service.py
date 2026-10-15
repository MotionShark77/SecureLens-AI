import pytest
from unittest.mock import AsyncMock

from services import ecosystem_service


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "ecosystem, expected",
    [
        ("npm", "npm"),
        ("pypi", "pypi"),
        ("maven", "maven"),
    ]
)
async def test_package_version_routing(
    monkeypatch,
    ecosystem,
    expected
):
    npm_mock = AsyncMock(return_value={"source": "npm"})
    pypi_mock = AsyncMock(return_value={"source": "pypi"})
    maven_mock = AsyncMock(return_value={"source": "maven"})

    monkeypatch.setattr(
        ecosystem_service,
        "get_package_version",
        npm_mock
    )
    monkeypatch.setattr(
        ecosystem_service,
        "get_pypi_package_version",
        pypi_mock
    )
    monkeypatch.setattr(
        ecosystem_service,
        "get_maven_package_version",
        maven_mock
    )

    result = await ecosystem_service.get_package_version_for_ecosystem(
        ecosystem,
        "example-package",
        "1.0.0"
    )

    assert result == {"source": expected}

    mocks = {
        "npm": npm_mock,
        "pypi": pypi_mock,
        "maven": maven_mock
    }

    for name, mock in mocks.items():
        if name == ecosystem:
            mock.assert_awaited_once_with(
                "example-package",
                "1.0.0"
            )
        else:
            mock.assert_not_awaited()


@pytest.mark.asyncio
async def test_unsupported_ecosystem_raises_error():
    with pytest.raises(ValueError, match="Unsupported ecosystem"):
        await ecosystem_service.get_package_version_for_ecosystem(
            "unknown",
            "example-package",
            "1.0.0"
        )

@pytest.mark.asyncio
@pytest.mark.parametrize(
    "ecosystem, expected",
    [
        ("npm", 1000),
        ("pypi", 2000),
        ("maven", 0),
    ]
)
async def test_downloads_routing(
    monkeypatch,
    ecosystem,
    expected
):
    npm_mock = AsyncMock(return_value=1000)
    pypi_mock = AsyncMock(return_value=2000)
    maven_mock = AsyncMock(return_value=0)

    monkeypatch.setattr(
        ecosystem_service,
        "get_downloads",
        npm_mock
    )
    monkeypatch.setattr(
        ecosystem_service,
        "get_pypi_downloads",
        pypi_mock
    )
    monkeypatch.setattr(
        ecosystem_service,
        "get_maven_downloads",
        maven_mock
    )

    result = await ecosystem_service.get_downloads_for_ecosystem(
        ecosystem,
        "example-package"
    )

    assert result == expected

    mocks = {
        "npm": npm_mock,
        "pypi": pypi_mock,
        "maven": maven_mock
    }

    for name, mock in mocks.items():
        if name == ecosystem:
            mock.assert_awaited_once_with("example-package")
        else:
            mock.assert_not_awaited()