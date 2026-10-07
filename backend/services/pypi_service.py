import httpx
from packaging.specifiers import SpecifierSet
from packaging.version import Version


async def get_package(package_name):
    url = f"https://pypi.org/pypi/{package_name}/json"

    async with httpx.AsyncClient(
        trust_env=False,
        timeout=10.0
    ) as client:
        response = await client.get(url)

    if response.status_code == 404:
        return None

    response.raise_for_status()

    return response.json()


async def get_package_version(
    package_name,
    version_spec
):
    package = await get_package(package_name)

    if package is None:
        return None, None

    info = package.get("info", {})

    latest_version = info.get("version")

    if not latest_version:
        return None, None

    releases = package.get("releases", {})

    if not version_spec:
        resolved_version = latest_version

    elif version_spec in releases:
        resolved_version = version_spec

    else:
        try:
            specifier = SpecifierSet(version_spec)
        except Exception:
            return None, None

        valid_versions = []

        for version in releases:
            try:
                parsed_version = Version(version)

                if parsed_version.is_prerelease:
                    continue

                if parsed_version in specifier:
                    valid_versions.append(parsed_version)

            except Exception:
                continue

        if not valid_versions:
            return None, None

        resolved_version = str(max(valid_versions))

    normalized_package = {
        "name": info.get("name"),
        "version": resolved_version,
        "description": info.get("summary"),
        "repository": (
            info.get("project_urls", {}).get("Repository")
            or info.get("project_urls", {}).get("Source")
            or info.get("project_urls", {}).get("Homepage")
        ),
        "maintainers": [],
        "time": {},
        "dependencies": {}
    }

    author = info.get("author") or info.get("maintainer")

    if author:
        normalized_package["maintainers"] = [
            {"name": author}
        ]

    return normalized_package, resolved_version


async def get_downloads(package_name):

    url = (
        f"https://pypistats.org/api/packages/"
        f"{package_name}/recent"
    )

    async with httpx.AsyncClient(
        trust_env=False,
        timeout=10.0
    ) as client:
        response = await client.get(url)

    if response.status_code != 200:
        return 0

    data = response.json()

    return data.get(
        "data",
        {}
    ).get(
        "last_month",
        0
    )