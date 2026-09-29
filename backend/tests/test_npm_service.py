import pytest
from services.npm_service import (resolve_npm_version,get_package_version)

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