from services.dependency_graph_service import DependencyGraph


def build_graph():
    graph = DependencyGraph()
    graph.add_dependency("app", "A")
    graph.add_dependency("app", "B")
    graph.add_dependency("A", "C")
    graph.add_dependency("B", "D")
    return graph


def test_bfs_traversal():
    graph = build_graph()

    assert graph.bfs("app") == [
        "app", "A", "B", "C", "D"
    ]


def test_dfs_traversal():
    graph = build_graph()

    assert graph.dfs("app") == [
        "app", "A", "C", "B", "D"
    ]


def test_graph_depth():
    graph = build_graph()

    assert graph.get_depth("app") == 2


def test_graph_width():
    graph = build_graph()

    assert graph.get_width("app") == 2


def test_cycle_detection():
    graph = build_graph()
    graph.add_dependency("C", "app")

    assert graph.has_cycle() is True


def test_acyclic_graph():
    graph = build_graph()

    assert graph.has_cycle() is False


def test_missing_start_node():
    graph = build_graph()

    assert graph.bfs("missing") == []
    assert graph.dfs("missing") == []
    assert graph.get_depth("missing") == 0


def test_graph_metrics():
    graph = build_graph()
    metrics = graph.get_metrics("app")

    assert metrics["node_count"] == 5
    assert metrics["edge_count"] == 4
    assert metrics["depth"] == 2
    assert metrics["width"] == 2
    assert metrics["has_cycle"] is False
