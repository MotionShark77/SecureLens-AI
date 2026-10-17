import httpx
import re
import xml.etree.ElementTree as ET

MAVEN_SEARCH_URL = "https://search.maven.org/solrsearch/select"


def _maven_version_key(value):
    parts = re.split(r"[.-]", value.lower())
    result = []

    for part in parts:
        match = re.fullmatch(r"(\d+)(.*)", part)

        if match:
            result.append((2, int(match.group(1))))

            if match.group(2):
                result.append((1, match.group(2)))
        else:
            result.append((1, part))

    return result


def _is_stable_version(value):
    return not re.search(
        r"(?i)(?:^|[.-])(alpha|beta|rc|snapshot|milestone|preview|ea)(?:[.-]?\d*|$)",
        value
    )

def _parse_pom_dependencies(pom_content):
    try:
        root = ET.fromstring(pom_content)
    except ET.ParseError:
        return {}

    namespace = ""

    if root.tag.startswith("{"):
        namespace = root.tag.split("}")[0] + "}"

    dependencies = root.find(
        f"{namespace}dependencies"
    )

    print("POM root:", root.tag)
    print("Namespace:", namespace)
    print("Dependencies element:", dependencies)

    if dependencies is None:
        return {}

    result = {}

    for dependency in dependencies.findall(
        f"{namespace}dependency"
    ):
        group_id = dependency.findtext(
            f"{namespace}groupId"
        )
        artifact_id = dependency.findtext(
            f"{namespace}artifactId"
        )
        version = dependency.findtext(
            f"{namespace}version"
        )
        scope = dependency.findtext(
            f"{namespace}scope",
            default="compile"
        )

        print(
            "Dependency:",
            group_id,
            artifact_id,
            version,
            scope
        )

        if not group_id or not artifact_id:
            print("Skipped: missing groupId or artifactId")
            continue

        if scope in ["test", "provided", "system"]:
            print("Skipped: excluded scope")
            continue

        if not version or "${" in version:
            print("Skipped: missing version or unresolved property")
            continue

        package_name = f"{group_id}:{artifact_id}"
        result[package_name] = version

    print(
        "Direct dependency count:",
        len(dependencies.findall(f"{namespace}dependency"))
    )

    return result

def _parse_pom_metadata(pom_content):
    try:
        root = ET.fromstring(pom_content)
    except ET.ParseError:
        return {
            "repository": None,
            "developers": [],
            "organization": None
        }

    if root.tag.startswith("{"):
        namespace = root.tag.split("}")[0] + "}"
    else:
        namespace = ""

    scm = root.find(f"{namespace}scm")
    repository = None

    if scm is not None:
        repository = (
            scm.findtext(f"{namespace}url")
            or scm.findtext(f"{namespace}connection")
            or scm.findtext(f"{namespace}developerConnection")
        )

    developers_element = root.find(
        f"{namespace}developers"
    )

    developers = []

    if developers_element is not None:
        for developer in developers_element.findall(
            f"{namespace}developer"
        ):
            developers.append({
                "id": developer.findtext(
                    f"{namespace}id"
                ),
                "name": developer.findtext(
                    f"{namespace}name"
                ),
                "email": developer.findtext(
                    f"{namespace}email"
                ),
                "organization": developer.findtext(
                    f"{namespace}organization"
                ),
                "url": developer.findtext(
                    f"{namespace}url"
                )
            })

    organization_element = root.find(
        f"{namespace}organization"
    )

    organization = None

    if organization_element is not None:
        organization = {
            "name": organization_element.findtext(
                f"{namespace}name"
            ),
            "url": organization_element.findtext(
                f"{namespace}url"
            )
        }

    return {
        "repository": repository,
        "developers": developers,
        "organization": organization
    }
    

async def _get_maven_versions(group_id, artifact_id):
    group_path = group_id.replace(".", "/")

    metadata_url = (
        "https://repo1.maven.org/maven2/"
        f"{group_path}/{artifact_id}/maven-metadata.xml"
    )

    async with httpx.AsyncClient(
        trust_env=False,
        timeout=15.0
    ) as client:
        response = await client.get(metadata_url)

    if response.status_code == 404:
        return []

    response.raise_for_status()

    try:
        root = ET.fromstring(response.text)
    except ET.ParseError:
        return []

    namespace = ""

    if root.tag.startswith("{"):
        namespace = root.tag.split("}")[0] + "}"

    versions_element = root.find(
        f"{namespace}versioning/{namespace}versions"
    )

    if versions_element is None:
        return []

    return [
        element.text.strip()
        for element in versions_element.findall(
            f"{namespace}version"
        )
        if element.text and element.text.strip()
    ]


async def get_package_version(package_name, version_spec):
    if ":" not in package_name:
        raise ValueError(
            "Maven package name must use groupId:artifactId format."
        )

    group_id, artifact_id = package_name.split(":", 1)

    if not group_id or not artifact_id:
        raise ValueError(
            "Maven package name must use groupId:artifactId format."
        )

    if version_spec and version_spec not in ["*", "latest"]:
        resolved_version = version_spec
    else:
        versions = await _get_maven_versions(
            group_id,
            artifact_id
        )

        if not versions:
            return None, None

        stable_versions = [
            value
            for value in versions
            if _is_stable_version(value)
        ]

        if not stable_versions:
            return None, None

        stable_versions = sorted(
            stable_versions,
            key=_maven_version_key,
            reverse=True
        )

        resolved_version = stable_versions[0]

    group_path = group_id.replace(".", "/")

    pom_url = (
        "https://repo1.maven.org/maven2/"
        f"{group_path}/{artifact_id}/{resolved_version}/"
        f"{artifact_id}-{resolved_version}.pom"
    )

    dependencies = {}
    dependency_metadata_available = False
    description = ""

    pom_metadata = {
        "repository": None,
        "developers": [],
        "organization": None
    }

    async with httpx.AsyncClient(
        trust_env=False,
        timeout=15.0
    ) as client:
        response = await client.get(pom_url)

        if response.status_code == 200:
            pom_content = response.text
            dependencies = _parse_pom_dependencies(
                pom_content
            )
            dependency_metadata_available = True
            pom_metadata = _parse_pom_metadata(
                pom_content
            )

            try:
                root = ET.fromstring(pom_content)

                if root.tag.startswith("{"):
                    namespace = root.tag.split("}")[0] + "}"
                else:
                    namespace = ""

                description = root.findtext(
                    f"{namespace}description",
                    default=""
                )
            except ET.ParseError:
                dependency_metadata_available = False

    package = {
        "name": package_name,
        "version": resolved_version,
        "description": description,
        "repository": pom_metadata["repository"],
        "developers": pom_metadata["developers"],
        "organization": pom_metadata["organization"],
        "maintainers": [],
        "dependencies": dependencies,
        "dependency_metadata_available": dependency_metadata_available,
        "deprecated": False,
        "time": {}
    }

    return package, resolved_version
async def get_downloads(package_name):
    return None