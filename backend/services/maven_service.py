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

        if not group_id or not artifact_id:
            continue

        if scope in ["test", "provided", "system"]:
            continue

        if not version or "${" in version:
            continue

        package_name = f"{group_id}:{artifact_id}"
        result[package_name] = version

    return result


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

    params = {
        "q": f'g:"{group_id}" AND a:"{artifact_id}"',
        "rows": 100,
        "wt": "json"
    }

    async with httpx.AsyncClient(
        trust_env=False,
        timeout=10.0
    ) as client:
        response = await client.get(
            MAVEN_SEARCH_URL,
            params=params
        )

    response.raise_for_status()

    documents = response.json().get(
        "response", {}
    ).get("docs", [])

    if not documents:
        return None, None

    versions = sorted(
        {
            document["v"]
            for document in documents
            if document.get("v")
        },
        key=_maven_version_key,
        reverse=True
    )

    if version_spec and version_spec not in ["*", "latest"]:
        if version_spec in versions:
            resolved_version = version_spec
        else:
            return None, None
    else:
        stable_versions = [
            value
            for value in versions
            if _is_stable_version(value)
        ]

        if not stable_versions:
            return None, None

        resolved_version = stable_versions[0]

    package = {
        "name": package_name,
        "version": resolved_version,
        "description": "",
        "repository": None,
        "maintainers": [],
        "dependencies": {},
        "dependency_metadata_available": False,
        "deprecated": False,
        "time": {}
    }

    return package, resolved_version


async def get_downloads(package_name):
    return 0