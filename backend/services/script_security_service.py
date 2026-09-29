LIFECYCLE_SCRIPTS = {
    "preinstall",
    "install",
    "postinstall"
}

SUSPICIOUS_PATTERNS = {
    "curl ",
    "wget ",
    "powershell",
    "invoke-webrequest",
    "invoke-expression",
    "cmd /c",
    "base64",
    "child_process",
    "eval(",
    "chmod +x"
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

    suspicious_scripts = []
    suspicious_patterns = []

    for script in lifecycle_scripts:
        command = str(script["command"]).lower()

        matched_patterns = []

        for pattern in SUSPICIOUS_PATTERNS:
            if pattern in command:
                matched_patterns.append(pattern)

        if matched_patterns:
            suspicious_scripts.append(script)
            suspicious_patterns.extend(
                matched_patterns
            )

    if suspicious_scripts:
        return {
            "has_lifecycle_scripts": True,
            "lifecycle_scripts": lifecycle_scripts,
            "risk": "suspicious",
            "reasons": [
                "A lifecycle script contains potentially risky command patterns.",
                "Manual review is recommended before installing the package."
            ],
            "suspicious_patterns": sorted(
                set(suspicious_patterns)
            )
        }

    return {
        "has_lifecycle_scripts": True,
        "lifecycle_scripts": lifecycle_scripts,
        "risk": "review",
        "reasons": [
            "Package contains npm lifecycle scripts that can execute commands during installation."
        ],
        "suspicious_patterns": []
    }