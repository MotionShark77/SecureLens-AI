from services.npm_service import (
    get_package,
    get_package_version,
    get_downloads
)

from services.pypi_service import (
    get_package as get_pypi_package,
    get_package_version as get_pypi_package_version,
    get_downloads as get_pypi_downloads
)

from services.maven_service import (
    get_package_version as get_maven_package_version,
    get_downloads as get_maven_downloads
)

async def get_package_for_ecosystem(ecosystem, package_name):
    if ecosystem == "npm":
        return await get_package(package_name)

    if ecosystem == "pypi":
        return await get_pypi_package(package_name)

    if ecosystem == "maven":
        package, version = await get_maven_package_version(
            package_name,
            "latest"
        )
        return package

    raise ValueError(
        f"Unsupported ecosystem: {ecosystem}"
    )

async def get_package_version_for_ecosystem(
    ecosystem,
    package_name,
    version_spec
):
    if ecosystem == "npm":
        return await get_package_version(
            package_name,
            version_spec
        )

    if ecosystem == "pypi":
        return await get_pypi_package_version(
            package_name,
            version_spec
        )

    if ecosystem == "maven":
        return await get_maven_package_version(
            package_name,
            version_spec
        )

    raise ValueError(
        f"Unsupported ecosystem: {ecosystem}"
    )


async def get_downloads_for_ecosystem(
    ecosystem,
    package_name
):
    if ecosystem == "npm":
        return await get_downloads(
            package_name
        )

    if ecosystem == "pypi":
        return await get_pypi_downloads(
            package_name
        )

    if ecosystem == "maven":
        return await get_maven_downloads(
            package_name
        )

    raise ValueError(
        f"Unsupported ecosystem: {ecosystem}"
    )


def detect_ecosystem_from_filename(filename: str) -> str | None:
    """Detect the package ecosystem from a manifest or lockfile filename."""
    lowered = (filename or "").strip().lower()
    basename = lowered.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]

    if basename in {"package.json", "package-lock.json"} or lowered.endswith(".json"):
        return "npm"
    if lowered.endswith(".txt"):
        return "pypi"
    if lowered.endswith(".xml"):
        return "maven"
    return None