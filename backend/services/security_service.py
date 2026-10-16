def analyze_package(package,version):
    if version is None:
        version = package.get("version")

    if version is None:
        version = package.get("dist-tags", {}).get("latest")

    result={
        "name":package.get("name"),
        "version":version,
        "description":package.get("description"),
        "risk":"unknown",
        "issues":[]
    }

    #basic checks
    if not package.get("repository"):
        result["issues"].append("Repository information is missing")

    if not package.get("maintainers"):
        result["issues"].append("Maintainer information is missing")

    #determine basic risk
    if len(result["issues"])==0:
        result["risk"]="low"
    elif len(result["issues"])==1:
        result["risk"]="medium"
    else:
        result["risk"]="high"

    return result