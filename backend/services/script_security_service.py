LIFECYCLE_SCRIPTS = {
    "preinstall",
    "install",
    "postinstall"
}

SUSPICIOUS_PATTERNS = {
    "remote_download": {
        "curl ",
        "wget ",
        "invoke-webrequest"
    },
    "command_execution": {
        "powershell",
        "invoke-expression",
        "cmd /c",
        "child_process"
    },
    "obfuscation": {
        "base64",
        "eval("
    },
    "permission_change": {
        "chmod +x"
    }
}

def contains_command(command, pattern):
    normalized = command.lower().strip()

    if pattern in {
        "base64",
        "eval("
    }:
        return pattern in normalized

    if normalized.startswith(pattern):
        return True

    separators = [
        "&&",
        "||",
        ";",
        "|"
    ]

    for separator in separators:
        parts = normalized.split(separator)

        for part in parts:
            if part.strip().startswith(pattern):
                return True

    return False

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
    suspicious_categories = []
    evidence = []

    for script in lifecycle_scripts:
        command = str(script["command"]).lower()

        matched_patterns = []
        matched_categories = []

        for category, patterns in SUSPICIOUS_PATTERNS.items():
            for pattern in patterns:
                if contains_command(command, pattern):
                    matched_patterns.append(pattern)
                    matched_categories.append(category)
                    evidence.append({
                        "script": script["name"],
                        "category": category,
                        "pattern": pattern
                    })

        if matched_patterns:
            suspicious_scripts.append(script)
            suspicious_patterns.extend(
                matched_patterns
            )
            suspicious_categories.extend(
                matched_categories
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
            ),
            "suspicious_categories": sorted(
                set(suspicious_categories)
            ),
            "evidence": evidence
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