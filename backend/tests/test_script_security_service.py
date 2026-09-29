from services.script_security_service import analyze_scripts


def test_no_lifecycle_scripts():
    package = {
        "scripts": {
            "test": "jest",
            "build": "webpack"
        }
    }

    result = analyze_scripts(package)

    assert result["has_lifecycle_scripts"] is False
    assert result["lifecycle_scripts"] == []
    assert result["risk"] == "none"


def test_detects_postinstall_script():
    package = {
        "scripts": {
            "test": "jest",
            "postinstall": "node setup.js"
        }
    }

    result = analyze_scripts(package)

    assert result["has_lifecycle_scripts"] is True
    assert len(result["lifecycle_scripts"]) == 1
    assert result["lifecycle_scripts"][0]["name"] == "postinstall"
    assert result["risk"] == "review"


def test_detects_multiple_lifecycle_scripts():
    package = {
        "scripts": {
            "preinstall": "node prepare.js",
            "install": "node install.js",
            "postinstall": "node setup.js"
        }
    }

    result = analyze_scripts(package)

    assert result["has_lifecycle_scripts"] is True
    assert len(result["lifecycle_scripts"]) == 3
    assert result["risk"] == "review"


def test_invalid_scripts_structure():
    package = {
        "scripts": []
    }

    result = analyze_scripts(package)

    assert result["has_lifecycle_scripts"] is False
    assert result["lifecycle_scripts"] == []
    assert result["risk"] == "none"