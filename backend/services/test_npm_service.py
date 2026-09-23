from services.npm_service import resolve_npm_version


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