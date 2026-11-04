import httpx
from semantic_version import Version, NpmSpec

async def get_package(package_name):
    url = f"https://registry.npmjs.org/{package_name}"

    async with httpx.AsyncClient(
        trust_env=False,
        timeout=10.0
    ) as client:
        response = await client.get(url)

    if response.status_code == 404:
        return None

    response.raise_for_status()
    return response.json()

def resolve_npm_version(package_data, version_spec):
    if not version_spec:
        return package_data.get(
            "dist-tags",
            {}
        ).get("latest")

    dist_tags = package_data.get(
        "dist-tags",
        {}
    )

    if version_spec in dist_tags:
        return dist_tags[version_spec]

    versions = package_data.get(
        "versions",
        {}
    )

    if version_spec in versions:
        return version_spec

    try:
        spec = NpmSpec(version_spec)
    except ValueError:
        return None

    valid_versions = []

    for version in versions:
        try:
            parsed_version = Version(version)

            if parsed_version.prerelease:
                continue

            if spec.match(parsed_version):
                valid_versions.append(
                    parsed_version
                )

        except ValueError:
            continue

    if not valid_versions:
        return None

    return str(max(valid_versions))

async def get_package_version(package_name, version_spec):
    package = await get_package(
        package_name
    )

    if package is None:
        return None, None

    resolved_version = resolve_npm_version(
        package,
        version_spec
    )

    if resolved_version is None:
        return None, None

    versions = package.get(
        "versions",
        {}
    )

    package_version = versions.get(resolved_version)

    if not package_version:
        return None, None

    npm_time = package.get("time", {})
    
    maintainers = (
        package.get("maintainers")
        or package_version.get("maintainers")
        or []
    )
    repository = (
        package_version.get("repository")
        or package.get("repository")
    )

    release_history = []

    for version, published_at in npm_time.items():
        if version in {"created", "modified"}:
            continue

        if not isinstance(published_at, str):
            continue

        try:
            parsed_version = Version(version)

            if parsed_version.prerelease:
                continue

            release_history.append({
                "version": version,
                "published_at": published_at
            })

        except ValueError:
            continue

    release_history.sort(
        key=lambda release: release["published_at"]
    )

    normalized_package = {
        **package_version,
        "repository": repository,
        "maintainers": maintainers,
        "time": {
            "created": npm_time.get("created"),
            "modified": npm_time.get("modified"),
            "releases": release_history
        },
        "maintenance_metadata": {
            "repository_available": True,
            "maintainers_available": True,
            "release_history_available": isinstance(
                npm_time, dict
            )
        }
    }

    return normalized_package, resolved_version

async def get_downloads(package_name):
    import urllib.parse

    encoded_name = urllib.parse.quote(
        package_name,
        safe=""
    )

    url = (
        "https://api.npmjs.org/downloads/"
        f"point/last-month/{encoded_name}"
    )

    try:
        async with httpx.AsyncClient(
            trust_env=False,
            timeout=10.0
        ) as client:
            response = await client.get(url)

        if response.status_code != 200:
            return None

        data = response.json()
        downloads = data.get("downloads")

        if (
            isinstance(downloads, int)
            and not isinstance(downloads, bool)
            and downloads >= 0
        ):
            return downloads

        return None

    except (httpx.HTTPError, ValueError):
        return None

