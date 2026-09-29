LIFECYCLE_SCRIPTS = {
    "preinstall",
    "install",
    "postinstall"
}


def analyze_scripts(package):
    scripts = package.get("scripts", {})

    if not isinstance(scripts, dict):
        return {
            "has_lifecycle_scripts": False,
            "lifecycle_scripts": [],
            "risk": "none",
            "reasons": []
        }

    lifecycle_scripts = []

    for script_name, command in scripts.items():
        if script_name in LIFECYCLE_SCRIPTS:
            lifecycle_scripts.append({
                "name": script_name,
                "command": command
            })

    if not lifecycle_scripts:
        return {
            "has_lifecycle_scripts": False,
            "lifecycle_scripts": [],
            "risk": "none",
            "reasons": []
        }

    return {
        "has_lifecycle_scripts": True,
        "lifecycle_scripts": lifecycle_scripts,
        "risk": "review",
        "reasons": [
            "Package contains npm lifecycle scripts that can execute commands during installation."
        ]
    }