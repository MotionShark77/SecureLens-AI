import httpx
import re
import defusedxml.ElementTree as ET
from defusedxml.common import DefusedXmlException
from datetime import datetime, timezone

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

def _parse_pom_dependencies(pom_content, inherited_versions=None):
    inherited_versions = inherited_versions or {}
    try:
        root = ET.fromstring(pom_content)
    except (ET.ParseError, DefusedXmlException):
        return {}

    if root.tag.startswith("{"):
        namespace = root.tag.split("}")[0] + "}"
    else:
        namespace = ""

    # Step 1: Read properties defined in this POM.
    properties = {}

    properties_element = root.find(f"{namespace}properties")

    if properties_element is not None:
        for prop in properties_element:
            property_name = prop.tag.split("}")[-1]

            if prop.text:
                properties[property_name] = prop.text.strip()

    # Also support basic project/pom built-in properties.
    project_group = root.findtext(f"{namespace}groupId")
    project_artifact = root.findtext(f"{namespace}artifactId")
    project_version = root.findtext(f"{namespace}version")

    parent = root.find(f"{namespace}parent")

    if parent is not None:
        parent_group = parent.findtext(f"{namespace}groupId")
        parent_version = parent.findtext(f"{namespace}version")

        if not project_group:
            project_group = parent_group

        if not project_version:
            project_version = parent_version

    if project_group:
        properties["project.groupId"] = project_group
        properties["pom.groupId"] = project_group

    if project_artifact:
        properties["project.artifactId"] = project_artifact
        properties["pom.artifactId"] = project_artifact

    if project_version:
        properties["project.version"] = project_version
        properties["pom.version"] = project_version

    # Resolve property references, including references to other properties.
    def resolve_properties(value):
        if not value:
            return None

        # Repeat to allow simple nested property references.
        for _ in range(10):
            updated = re.sub(
                r"\$\{([^}]+)\}",
                lambda match: properties.get(
                    match.group(1),
                    match.group(0)
                ),
                value
            )

            if updated == value:
                break

            value = updated

        # If any unresolved property remains, return None.
        if "${" in value:
            return None

        return value.strip()

    # Step 2: Read dependencyManagement versions.
    managed_versions = {}

    management_element = root.find(
        f"{namespace}dependencyManagement/"
        f"{namespace}dependencies"
    )

    if management_element is not None:
        for dependency in management_element.findall(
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

            if not group_id or not artifact_id or not version:
                continue

            version = resolve_properties(version)

            if version:
                managed_versions[
                    (group_id.strip(), artifact_id.strip())
                ] = version

    # Step 3: Parse direct dependencies.
    dependencies_element = root.find(
        f"{namespace}dependencies"
    )

    if dependencies_element is None:
        return {}

    result = {}

    for dependency in dependencies_element.findall(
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

        group_id = group_id.strip()
        artifact_id = artifact_id.strip()
        scope = (scope or "compile").strip()

        if scope in {"test", "provided", "system"}:
            continue

                # Prefer an explicit version, then local dependencyManagement,
        # then inherited dependencyManagement.
        if version:
            version = resolve_properties(version)

        else:
            version = managed_versions.get(
                (group_id, artifact_id)
            )

            if not version:
                version = inherited_versions.get(
                    f"{group_id}:{artifact_id}"
                )

        # Do not submit dependencies with unknown versions to the scanner.
        if not version:
            continue

        result[f"{group_id}:{artifact_id}"] = version

    return result

def _parse_pom_metadata(pom_content):
    try:
        root = ET.fromstring(pom_content)
    except (ET.ParseError, DefusedXmlException):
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

async def _fetch_parent_pom(group_id, artifact_id, version):
    if not group_id or not artifact_id or not version:
        return None

    group_path = group_id.replace(".", "/")

    pom_url = (
        "https://repo1.maven.org/maven2/"
        f"{group_path}/{artifact_id}/{version}/"
        f"{artifact_id}-{version}.pom"
    )

    try:
        async with httpx.AsyncClient(
            trust_env=False,
            timeout=15.0,
        ) as client:
            response = await client.get(pom_url)

            if response.status_code == 404:
                return None

            response.raise_for_status()

            try:
                ET.fromstring(response.text)
            except (ET.ParseError, DefusedXmlException):
                return None

            return response.text

    except httpx.RequestError:
        # Handle connection failures, timeouts, and transport errors.
        return None

async def _resolve_parent_dependencies(pom_content, visited=None):
    if visited is None:
        visited = set()

    try:
        root = ET.fromstring(pom_content)
    except (ET.ParseError, DefusedXmlException):
        return {}

    if root.tag.startswith("{"):
        namespace = root.tag.split("}")[0] + "}"
    else:
        namespace = ""

    # Extract parent coordinates.
    parent = root.find(f"{namespace}parent")

    if parent is None:
        return {}

    group_id = parent.findtext(f"{namespace}groupId")
    artifact_id = parent.findtext(f"{namespace}artifactId")
    version = parent.findtext(f"{namespace}version")

    if not group_id or not artifact_id or not version:
        return {}

    coordinates = (group_id.strip(), artifact_id.strip(), version.strip())

    # Prevent circular parent references.
    if coordinates in visited:
        return {}

    visited.add(coordinates)

    parent_content = await _fetch_parent_pom(
        coordinates[0],
        coordinates[1],
        coordinates[2]
    )

    if not parent_content:
        return {}

    try:
        parent_root = ET.fromstring(parent_content)
    except (ET.ParseError, DefusedXmlException):
        return {}

    parent_namespace = (
        parent_root.tag.split("}")[0] + "}"
        if parent_root.tag.startswith("{")
        else ""
    )

    # Resolve the parent's own inherited dependency information first.
    inherited = await _resolve_parent_dependencies(
        parent_content,
        visited
    )

    # Collect properties defined in the parent.
    properties = {}

    properties_element = parent_root.find(
        f"{parent_namespace}properties"
    )

    if properties_element is not None:
        for prop in properties_element:
            if prop.text:
                properties[prop.tag.split("}")[-1]] = prop.text.strip()

    # Resolve simple property references, including nested references.
    def resolve_property(value):
        if not value:
            return None

        for _ in range(10):
            updated = re.sub(
                r"\$\{([^}]+)\}",
                lambda match: properties.get(
                    match.group(1),
                    match.group(0)
                ),
                value
            )

            if updated == value:
                break

            value = updated

        if "${" in value:
            return None

        return value.strip()

    # Extract managed dependency versions from the parent.
    managed = {}

    management = parent_root.find(
        f"{parent_namespace}dependencyManagement/"
        f"{parent_namespace}dependencies"
    )

    if management is not None:
        for dependency in management.findall(
            f"{parent_namespace}dependency"
        ):
            dependency_group = dependency.findtext(
                f"{parent_namespace}groupId"
            )
            dependency_artifact = dependency.findtext(
                f"{parent_namespace}artifactId"
            )
            dependency_version = dependency.findtext(
                f"{parent_namespace}version"
            )

            if not dependency_group or not dependency_artifact:
                continue

            if dependency_version:
                dependency_version = resolve_property(
                    dependency_version
                )

            if dependency_version:
                managed[
                    f"{dependency_group.strip()}:{dependency_artifact.strip()}"
                ] = dependency_version

    # Child/nearer parent declarations should take precedence over
    # declarations inherited from more distant ancestors.
    inherited.update(managed)

    return inherited

async def _resolve_imported_boms(pom_content, visited=None):
    if visited is None:
        visited = set()

    try:
        root = ET.fromstring(pom_content)
    except (ET.ParseError, DefusedXmlException):
        return {}

    namespace = (
        root.tag.split("}")[0] + "}"
        if root.tag.startswith("{")
        else ""
    )

    properties = {}
    properties_element = root.find(f"{namespace}properties")

    if properties_element is not None:
        for prop in properties_element:
            if prop.text:
                properties[prop.tag.split("}")[-1]] = prop.text.strip()

    def resolve_property(value):
        if not value:
            return None

        for _ in range(10):
            updated = re.sub(
                r"\$\{([^}]+)\}",
                lambda match: properties.get(
                    match.group(1),
                    match.group(0)
                ),
                value
            )

            if updated == value:
                break

            value = updated

        if "${" in value:
            return None

        return value.strip()

    management = root.find(
        f"{namespace}dependencyManagement/"
        f"{namespace}dependencies"
    )

    if management is None:
        return {}

    managed = {}

    for dependency in management.findall(
        f"{namespace}dependency"
    ):
        scope = dependency.findtext(
            f"{namespace}scope",
            default=""
        )
        dependency_type = dependency.findtext(
            f"{namespace}type",
            default="jar"
        )

        if scope.strip() != "import" or dependency_type.strip() != "pom":
            continue

        group_id = resolve_property(
            dependency.findtext(f"{namespace}groupId")
        )
        artifact_id = resolve_property(
            dependency.findtext(f"{namespace}artifactId")
        )
        version = resolve_property(
            dependency.findtext(f"{namespace}version")
        )

        if not group_id or not artifact_id or not version:
            continue

        coordinates = (group_id, artifact_id, version)

        if coordinates in visited:
            continue

        visited.add(coordinates)

        bom_url = (
            "https://repo1.maven.org/maven2/"
            f"{group_id.replace('.', '/')}/{artifact_id}/{version}/"
            f"{artifact_id}-{version}.pom"
        )

        try:
            async with httpx.AsyncClient(
                trust_env=False,
                timeout=15.0
            ) as client:
                response = await client.get(bom_url)

            if response.status_code != 200:
                continue

            bom_content = response.text

        except httpx.RequestError:
            continue

        bom_versions = await _resolve_imported_boms(
            bom_content,
            visited
        )

        for key, value in bom_versions.items():
            managed.setdefault(key, value)

        try:
            bom_root = ET.fromstring(bom_content)
        except (ET.ParseError, DefusedXmlException):
            continue

        bom_namespace = (
            bom_root.tag.split("}")[0] + "}"
            if bom_root.tag.startswith("{")
            else ""
        )

        bom_properties = {}
        bom_properties_element = bom_root.find(
            f"{bom_namespace}properties"
        )

        if bom_properties_element is not None:
            for prop in bom_properties_element:
                if prop.text:
                    bom_properties[prop.tag.split("}")[-1]] = (
                        prop.text.strip()
                    )

        def resolve_bom_property(value):
            if not value:
                return None

            for _ in range(10):
                updated = re.sub(
                    r"\$\{([^}]+)\}",
                    lambda match: bom_properties.get(
                        match.group(1),
                        match.group(0)
                    ),
                    value
                )

                if updated == value:
                    break

                value = updated

            if "${" in value:
                return None

            return value.strip()

        bom_management = bom_root.find(
            f"{bom_namespace}dependencyManagement/"
            f"{bom_namespace}dependencies"
        )

        if bom_management is None:
            continue

        for item in bom_management.findall(
            f"{bom_namespace}dependency"
        ):
            item_scope = item.findtext(
                f"{bom_namespace}scope",
                default=""
            )
            item_type = item.findtext(
                f"{bom_namespace}type",
                default="jar"
            )

            if item_scope.strip() == "import" and item_type.strip() == "pom":
                continue

            item_group = resolve_bom_property(
                item.findtext(f"{bom_namespace}groupId")
            )
            item_artifact = resolve_bom_property(
                item.findtext(f"{bom_namespace}artifactId")
            )
            item_version = resolve_bom_property(
                item.findtext(f"{bom_namespace}version")
            )

            if item_group and item_artifact and item_version:
                managed.setdefault(
                    f"{item_group}:{item_artifact}",
                    item_version
                )

    return managed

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
    except (ET.ParseError, DefusedXmlException):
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

async def _get_maven_release_history(group_id, artifact_id):
    releases = []
    start = 0
    rows = 2000

    params = {
        "q": f'g:"{group_id}" AND a:"{artifact_id}"',
        "core": "gav",
        "rows": rows,
        "start": start,
        "wt": "json",
        "fl": "g,a,v,timestamp",
        "sort": "timestamp asc"
    }

    async with httpx.AsyncClient(
        trust_env=False,
        timeout=15.0
    ) as client:
        response = await client.get(
            MAVEN_SEARCH_URL,
            params=params
        )

    response.raise_for_status()
    data = response.json()

    if not isinstance(data, dict):
        return [], False

    response_data = data.get("response")

    if not isinstance(response_data, dict):
        return [], False

    docs = response_data.get("docs")

    if not isinstance(docs, list):
        return [], False

    seen_versions = set()

    for item in docs:
        version = item.get("v")
        timestamp = item.get("timestamp")

        if not version or not timestamp:
            continue

        if not _is_stable_version(version):
            continue

        try:
            published_date = datetime.fromtimestamp(
                int(timestamp) / 1000,
                tz=timezone.utc
            )
        except (ValueError, TypeError, OSError):
            continue

        if version in seen_versions:
            continue

        seen_versions.add(version)

        releases.append({
            "version": version,
            "published_at": published_date.isoformat(
                timespec="seconds"
            ).replace("+00:00", "Z")
        })

    releases.sort(
        key=lambda release: release["published_at"]
    )

    return releases, True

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
    unresolved_dependencies = []
    dependency_metadata_available = False
    description = ""

    pom_metadata = {
        "repository": None,
        "developers": [],
        "organization": None
    }
    pom_metadata_available = False
    release_history = []

    async with httpx.AsyncClient(
        trust_env=False,
        timeout=15.0
    ) as client:
        response = await client.get(pom_url)

        if response.status_code == 200:
            pom_content = response.text
            inherited_versions = await _resolve_parent_dependencies(
                pom_content
            )

            bom_versions = await _resolve_imported_boms(
                pom_content
            )

            inherited_versions.update(bom_versions)
            dependencies = _parse_pom_dependencies(
                pom_content,
                inherited_versions=inherited_versions
            )

            unresolved_dependencies = _get_unresolved_pom_dependencies(
                pom_content,
                inherited_versions=inherited_versions
            )
            dependency_metadata_available = True
            pom_metadata = _parse_pom_metadata(
                pom_content
            )
            pom_metadata_available = True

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
            except (ET.ParseError, DefusedXmlException):
                dependency_metadata_available = False

    release_history = []
    release_history_available = False

    try:
        (
            release_history,
            release_history_available
        ) = await _get_maven_release_history(
            group_id,
            artifact_id
        )
    except Exception:
        release_history_available = False

    developers = pom_metadata["developers"]

    package = {
        "name": package_name,
        "version": resolved_version,
        "description": description,
        "repository": pom_metadata["repository"],
        "developers": developers,
        "organization": pom_metadata["organization"],
        "maintainers": developers,
        "dependencies": dependencies,
        "unresolved_dependencies": unresolved_dependencies,
        "dependency_metadata_available": dependency_metadata_available,
        "deprecated": False,
        "time": {
            "releases": release_history
        },
        "maintenance_metadata": {
            "repository_available": bool(pom_metadata["repository"]),
            "maintainers_available": bool(developers),
            "release_history_available": bool(release_history)
        }
    }

    if release_history:
        package["time"]["modified"] = (
            release_history[-1]["published_at"]
        )

    return package, resolved_version

async def get_downloads(package_name):
    return None

def _get_unresolved_pom_dependencies(
    pom_content,
    inherited_versions=None
):
    inherited_versions = inherited_versions or {}

    try:
        root = ET.fromstring(pom_content)
    except (ET.ParseError, DefusedXmlException):
        return []

    if root.tag.startswith("{"):
        namespace = root.tag.split("}")[0] + "}"
    else:
        namespace = ""

    properties = {}
    properties_element = root.find(f"{namespace}properties")

    if properties_element is not None:
        for prop in properties_element:
            property_name = prop.tag.split("}")[-1]
            if prop.text:
                properties[property_name] = prop.text.strip()

    project_group = root.findtext(f"{namespace}groupId")
    project_artifact = root.findtext(f"{namespace}artifactId")
    project_version = root.findtext(f"{namespace}version")

    parent = root.find(f"{namespace}parent")

    if parent is not None:
        parent_group = parent.findtext(f"{namespace}groupId")
        parent_version = parent.findtext(f"{namespace}version")

        if not project_group:
            project_group = parent_group

        if not project_version:
            project_version = parent_version

    if project_group:
        properties["project.groupId"] = project_group
        properties["pom.groupId"] = project_group

    if project_artifact:
        properties["project.artifactId"] = project_artifact
        properties["pom.artifactId"] = project_artifact

    if project_version:
        properties["project.version"] = project_version
        properties["pom.version"] = project_version

    def resolve_properties(value):
        if not value:
            return None

        for _ in range(10):
            updated = re.sub(
                r"\$\{([^}]+)\}",
                lambda match: properties.get(
                    match.group(1),
                    match.group(0)
                ),
                value
            )

            if updated == value:
                break

            value = updated

        if "${" in value:
            return None

        return value.strip()

    managed_versions = {}

    management_element = root.find(
        f"{namespace}dependencyManagement/"
        f"{namespace}dependencies"
    )

    if management_element is not None:
        for dependency in management_element.findall(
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

            if not group_id or not artifact_id or not version:
                continue

            version = resolve_properties(version)

            if version:
                managed_versions[
                    (group_id.strip(), artifact_id.strip())
                ] = version

    dependencies_element = root.find(
        f"{namespace}dependencies"
    )

    if dependencies_element is None:
        return []

    unresolved = []

    for dependency in dependencies_element.findall(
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

        group_id = group_id.strip()
        artifact_id = artifact_id.strip()
        scope = (scope or "compile").strip()

        if scope in {"test", "provided", "system"}:
            continue

        if version:
            version = resolve_properties(version)
        else:
            version = managed_versions.get(
                (group_id, artifact_id)
            )

            if not version:
                version = inherited_versions.get(
                    f"{group_id}:{artifact_id}"
                )

        if not version:
            unresolved.append({
                "group_id": group_id,
                "artifact_id": artifact_id,
                "dependency": f"{group_id}:{artifact_id}",
                "reason": "version_missing_or_unresolved"
            })

    return unresolved