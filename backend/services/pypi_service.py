import httpx
from packaging.specifiers import SpecifierSet
from packaging.version import Version
from packaging.requirements import Requirement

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

    project_urls = info.get("project_urls") or {}

    repository = (
        project_urls.get("Repository")
        or project_urls.get("Source")
        or project_urls.get("Homepage")
    )

    dependency_metadata_available = (
        info.get("requires_dist") is not None
    )

    declared_dependencies = {}

    for requirement in info.get("requires_dist") or []:
        try:
            parsed_requirement = Requirement(requirement)
            dependency_name = parsed_requirement.name

            declared_dependencies[dependency_name] = requirement

        except Exception:
            continue

    normalized_package = {
        "name": info.get("name"),
        "version": resolved_version,
        "description": info.get("summary"),
        "repository": repository,
        "maintainers": [],
        "time": {},
        "dependencies": declared_dependencies,
        "dependency_metadata_available": dependency_metadata_available,
        "deprecated": False
    }

    release_files = package.get(
        "releases",
        {}
    ).get(
        resolved_version,
        []
    )

    release_dates = [
        item.get("upload_time_iso_8601")
        or item.get("upload_time")
        for item in release_files
        if item.get("upload_time_iso_8601")
        or item.get("upload_time")
    ]

    if release_dates:
        normalized_package["time"]["modified"] = max(
            release_dates
        )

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

    try:
        async with httpx.AsyncClient(
            trust_env=False,
            timeout=10.0
        ) as client:
            response = await client.get(url)

        if response.status_code != 200:
            return None

        data = response.json()

        if not isinstance(data, dict):
            return None

        downloads_data = data.get("data")

        if not isinstance(downloads_data, dict):
            return None

        downloads = downloads_data.get("last_month")

        if ( 
            isinstance(downloads, int) 
            and not isinstance(downloads, bool) 
            and downloads >= 0 
        ): 
            return downloads

        return None

    except (httpx.HTTPError, ValueError):
        return None