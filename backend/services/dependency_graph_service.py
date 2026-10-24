from collections import defaultdict, deque
import asyncio
from services.ecosystem_service import (
    get_package_version_for_ecosystem
)

class DependencyGraph:
    def __init__(self):
        self.graph = defaultdict(set)

    def add_dependency(self, package, dependency):
        self.graph[package].add(dependency)
        self.graph.setdefault(dependency, set())

    def bfs(self, start):
        if start not in self.graph:
            return []

        visited = set()
        queue = deque([start])
        result = []

        while queue:
            package = queue.popleft()

            if package in visited:
                continue

            visited.add(package)
            result.append(package)

            for dependency in sorted(self.graph[package]):
                if dependency not in visited:
                    queue.append(dependency)

        return result

    def dfs(self, start):
        if start not in self.graph:
            return []

        visited = set()
        result = []

        def visit(package):
            if package in visited:
                return

            visited.add(package)
            result.append(package)

            for dependency in sorted(self.graph[package]):
                visit(dependency)

        visit(start)
        return result

    def get_depth(self, start):
        if start not in self.graph:
            return 0

        distances = {start: 0}
        queue = deque([start])

        while queue:
            package = queue.popleft()

            for dependency in self.graph[package]:
                if dependency not in distances:
                    distances[dependency] = distances[package] + 1
                    queue.append(dependency)

        return max(distances.values(), default=0)

    def get_width(self, start):
        if start not in self.graph:
            return 0

        queue = deque([start])
        visited = {start}
        maximum_width = 1

        while queue:
            level_size = len(queue)
            maximum_width = max(maximum_width, level_size)

            for _ in range(level_size):
                package = queue.popleft()

                for dependency in self.graph[package]:
                    if dependency not in visited:
                        visited.add(dependency)
                        queue.append(dependency)

        return maximum_width

    def has_cycle(self):
        visited = set()
        active = set()

        def visit(package):
            visited.add(package)
            active.add(package)

            for dependency in self.graph[package]:
                if dependency not in visited:
                    if visit(dependency):
                        return True
                elif dependency in active:
                    return True

            active.remove(package)
            return False

        for package in list(self.graph):
            if package not in visited:
                if visit(package):
                    return True

        return False

    def get_metrics(self, start):
        if start not in self.graph:
            return {
                "node_count": 0,
                "edge_count": 0,
                "depth": 0,
                "width": 0,
                "has_cycle": False,
                "bfs": [],
                "dfs": []
            }

        bfs_nodes = self.bfs(start)
        reachable = set(bfs_nodes)
        edge_count = sum(
            len(self.graph[package] & reachable)
            for package in reachable
        )

        visited = set()
        active = set()

        def visit(package):
            visited.add(package)
            active.add(package)

            for dependency in self.graph[package] & reachable:
                if dependency not in visited:
                    if visit(dependency):
                        return True
                elif dependency in active:
                    return True

            active.remove(package)
            return False

        has_cycle = visit(start) if start not in visited else False

        return {
            "node_count": len(reachable),
            "edge_count": edge_count,
            "depth": self.get_depth(start),
            "width": self.get_width(start),
            "has_cycle": has_cycle,
            "bfs": bfs_nodes,
            "dfs": self.dfs(start)
        }

class DependencyGraphResolver:
    def __init__(self, max_depth=5, max_nodes=200):
        self.max_depth = max_depth
        self.max_nodes = max_nodes
        self.graph = DependencyGraph()
        self.nodes = {}
        self.unresolved = []
        self._visited = set()
        self._resolution_cache = {}

    @staticmethod
    def _node_id(ecosystem, package_name, version):
        return f"{ecosystem.lower()}:{package_name}@{version}"

    async def build(self, dependencies, ecosystem="npm"):
        self.graph = DependencyGraph()
        self.nodes = {}
        self.unresolved = []
        self._visited = set()
        self._resolution_cache = {}

        roots = []

        for package_name, version_spec in dependencies.items():
            node_id = await self._resolve(
                package_name,
                version_spec or "latest",
                ecosystem,
                depth=0,
                parent=None
            )

            if node_id is not None:
                roots.append(node_id)

        return {
            "roots": roots,
            "nodes": self.nodes,
            "unresolved": self.unresolved,
            "metrics": {
                root: self.graph.get_metrics(root)
                for root in roots
            }
        }

    def _normalize_dependency(self, name, version_spec, ecosystem):
        ecosystem = ecosystem.lower()

        if ecosystem != "pypi":
            return name, version_spec or "latest"

        from packaging.requirements import InvalidRequirement, Requirement

        requirement_text = (
            name
            if version_spec is None
            else f"{name}{version_spec}"
        )

        try:
            requirement = Requirement(requirement_text)
        except InvalidRequirement:
            try:
                requirement = Requirement(name)
            except InvalidRequirement:
                return None, None

        if requirement.marker is not None:
            try:
                if not requirement.marker.evaluate():
                    return None, None
            except Exception:
                return None, None

        normalized_name = requirement.name

        if requirement.specifier:
            normalized_version = str(requirement.specifier)
        else:
            normalized_version = "latest"

        return normalized_name, normalized_version

    async def _get_package(self, ecosystem, package_name, version_spec):
        cache_key = (
            ecosystem.lower(),
            package_name,
            version_spec or "latest"
        )

        if cache_key not in self._resolution_cache:
            try:
                self._resolution_cache[cache_key] = (
                    await get_package_version_for_ecosystem(
                        ecosystem,
                        package_name,
                        version_spec
                    )
                )
            except Exception:
                self._resolution_cache[cache_key] = None

        return self._resolution_cache[cache_key]

    async def _resolve(
        self,
        package_name,
        version_spec,
        ecosystem,
        depth,
        parent
    ):
        if depth > self.max_depth:
            self.unresolved.append({
                "name": package_name,
                "version": version_spec,
                "reason": "Maximum traversal depth reached."
            })
            return None

        normalized_name, normalized_version = (
            self._normalize_dependency(
                package_name,
                version_spec,
                ecosystem
            )
        )

        if normalized_name is None:
            self.unresolved.append({
                "name": package_name,
                "version": version_spec,
                "reason": "Invalid or incompatible dependency requirement."
            })
            return None

        cache_key = (
            ecosystem.lower(),
            normalized_name,
            normalized_version or "latest"
        )

        if len(self.nodes) >= self.max_nodes:
            cached = self._resolution_cache.get(cache_key)

            if cached and cached[0] is not None and cached[1] is not None:
                existing_id = self._node_id(
                    ecosystem,
                    normalized_name,
                    cached[1]
                )

                if existing_id in self.nodes:
                    if parent is not None:
                        self.graph.add_dependency(parent, existing_id)
                    return existing_id

            self.unresolved.append({
                "name": normalized_name,
                "version": normalized_version,
                "reason": "Maximum graph node limit reached."
            })
            return None

        result = await self._get_package(
            ecosystem,
            normalized_name,
            normalized_version
        )

        if result is None:
            self.unresolved.append({
                "name": normalized_name,
                "version": normalized_version,
                "reason": "Package metadata lookup failed."
            })
            return None

        package, resolved_version = result

        if package is None or resolved_version is None:
            self.unresolved.append({
                "name": normalized_name,
                "version": normalized_version,
                "reason": "Package or version could not be resolved."
            })
            return None

        node_id = self._node_id(
            ecosystem,
            normalized_name,
            resolved_version
        )

        if parent is not None:
            self.graph.add_dependency(parent, node_id)

        if node_id in self._visited:
            return node_id

        if len(self.nodes) >= self.max_nodes:
            self.unresolved.append({
                "name": normalized_name,
                "version": resolved_version,
                "reason": "Maximum graph node limit reached."
            })
            return None

        self._visited.add(node_id)

        self.nodes[node_id] = {
            "name": normalized_name,
            "version": resolved_version,
            "ecosystem": ecosystem.lower(),
            "dependencies": []
        }

        self.graph.graph[node_id]

        if "dependencies" not in package:
            metadata_available = package.get(
                "dependency_metadata_available"
            )

            if metadata_available is False:
                self.unresolved.append({
                    "name": normalized_name,
                    "version": resolved_version,
                    "reason": "Dependency metadata is unavailable."
                })

            return node_id

        package_dependencies = package.get("dependencies")

        if not isinstance(package_dependencies, dict):
            self.unresolved.append({
                "name": normalized_name,
                "version": resolved_version,
                "reason": "Dependency metadata has an invalid format."
            })
            return node_id

        for child_name, child_version in package_dependencies.items():
            if ecosystem.lower() == "pypi":
                child_name, child_version = (
                    self._normalize_dependency(
                        child_name,
                        child_version,
                        ecosystem
                    )
                )

                if child_name is None:
                    self.unresolved.append({
                        "name": package_name,
                        "version": child_version,
                        "reason": "Invalid Python dependency requirement."
                    })
                    continue

            self.nodes[node_id]["dependencies"].append(child_name)

            await self._resolve(
                child_name,
                child_version,
                ecosystem,
                depth + 1,
                parent=node_id
            )

        return node_id