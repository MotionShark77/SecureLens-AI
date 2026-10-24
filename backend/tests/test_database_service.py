import pytest

from datetime import datetime, timedelta, timezone

from services import database_service


class MockCollection:
    def __init__(self, document=None):
        self.document = document
        self.saved = None

    async def find_one(self, query):
        if self.document is None:
            return None

        expiry = self.document.get("expires_at")

        if expiry is not None and expiry <= datetime.now(timezone.utc):
            return None

        return self.document

    async def update_one(self, query, update, upsert=False):
        self.saved = update["$set"]
        self.document = self.saved
        return None


@pytest.mark.asyncio
async def test_cache_miss(monkeypatch):
    collection = MockCollection()

    async def mock_get_collection():
        return collection

    monkeypatch.setattr(
        database_service,
        "get_cache_collection",
        mock_get_collection
    )

    result = await database_service.get_cached_vulnerabilities(
        "example-package",
        "1.0.0",
        "npm"
    )

    assert result is None


@pytest.mark.asyncio
async def test_cache_hit(monkeypatch):
    vulnerabilities = [{"id": "TEST-001", "severity": "high"}]

    collection = MockCollection({
        "vulnerabilities": vulnerabilities,
        "expires_at": datetime.now(timezone.utc) + timedelta(hours=1)
    })

    async def mock_get_collection():
        return collection

    monkeypatch.setattr(
        database_service,
        "get_cache_collection",
        mock_get_collection
    )

    result = await database_service.get_cached_vulnerabilities(
        "example-package",
        "1.0.0",
        "npm"
    )

    assert result == vulnerabilities


@pytest.mark.asyncio
async def test_expired_cache_entry_is_not_returned(monkeypatch):
    collection = MockCollection({
        "vulnerabilities": [{"id": "TEST-001"}],
        "expires_at": datetime.now(timezone.utc) - timedelta(hours=1)
    })

    async def mock_get_collection():
        return collection

    monkeypatch.setattr(
        database_service,
        "get_cache_collection",
        mock_get_collection
    )

    result = await database_service.get_cached_vulnerabilities(
        "example-package",
        "1.0.0",
        "npm"
    )

    assert result is None


@pytest.mark.asyncio
async def test_database_failure_returns_cache_miss(monkeypatch):
    async def mock_get_collection():
        raise database_service.PyMongoError("Database unavailable")

    monkeypatch.setattr(
        database_service,
        "get_cache_collection",
        mock_get_collection
    )

    result = await database_service.get_cached_vulnerabilities(
        "example-package",
        "1.0.0",
        "npm"
    )

    assert result is None


@pytest.mark.asyncio
async def test_cache_write(monkeypatch):
    collection = MockCollection()

    async def mock_get_collection():
        return collection

    monkeypatch.setattr(
        database_service,
        "get_cache_collection",
        mock_get_collection
    )

    vulnerabilities = [{"id": "TEST-002", "severity": "critical"}]

    result = await database_service.cache_vulnerabilities(
        "example-package",
        "2.0.0",
        "PyPI",
        vulnerabilities
    )

    assert result is True
    assert collection.saved["package_name"] == "example-package"
    assert collection.saved["version"] == "2.0.0"
    assert collection.saved["ecosystem"] == "PyPI"
    assert collection.saved["vulnerabilities"] == vulnerabilities
    assert collection.saved["expires_at"] > datetime.now(timezone.utc)

@pytest.mark.asyncio
async def test_cache_collection_initializes_indexes(monkeypatch):
    calls = {
        "ping": 0,
        "indexes": []
    }

    class MockAdmin:
        async def command(self, command):
            assert command == "ping"
            calls["ping"] += 1

    class MockDatabase:
        def __init__(self):
            self.admin = MockAdmin()

        def __getitem__(self, name):
            assert name == "vulnerability_cache"
            return collection

    class MockClient:
        def __init__(self, *args, **kwargs):
            self.admin = MockAdmin()
            self.database = MockDatabase()

        def __getitem__(self, name):
            assert name == database_service.MONGODB_DATABASE
            return self.database

        async def close(self):
            pass

    class MockIndexCollection:
        async def create_index(self, keys, **kwargs):
            calls["indexes"].append((keys, kwargs))

    collection = MockIndexCollection()

    monkeypatch.setattr(
        database_service,
        "AsyncMongoClient",
        MockClient
    )

    monkeypatch.setattr(
        database_service,
        "_client",
        None
    )

    monkeypatch.setattr(
        database_service,
        "_collection",
        None
    )

    monkeypatch.setattr(
        database_service,
        "_client_loop",
        None
    )

    monkeypatch.setattr(
        database_service,
        "_indexes_initialized",
        False
    )

    result = await database_service.get_cache_collection()

    assert result is collection
    assert calls["ping"] == 1
    assert len(calls["indexes"]) == 2

@pytest.mark.asyncio
async def test_cache_collection_reuses_initialized_client(monkeypatch):
    calls = {
        "clients": 0,
        "pings": 0,
        "indexes": 0
    }

    class MockAdmin:
        async def command(self, command):
            calls["pings"] += 1

    class MockCollection:
        async def create_index(self, keys, **kwargs):
            calls["indexes"] += 1

    collection = MockCollection()

    class MockClient:
        def __init__(self, *args, **kwargs):
            calls["clients"] += 1
            self.admin = MockAdmin()

        def __getitem__(self, database_name):
            return MockDatabase()

        async def close(self):
            pass

    def mock_client(*args, **kwargs):
        return MockClient(*args, **kwargs)

    class MockDatabase:
        def __getitem__(self, collection_name):
            return collection

    monkeypatch.setattr(
        database_service,
        "AsyncMongoClient",
        mock_client
    )
    monkeypatch.setattr(database_service, "_client", None)
    monkeypatch.setattr(database_service, "_collection", None)
    monkeypatch.setattr(database_service, "_client_loop", None)
    monkeypatch.setattr(
        database_service,
        "_indexes_initialized",
        False
    )

    first = await database_service.get_cache_collection()
    second = await database_service.get_cache_collection()

    assert first is second
    assert calls["clients"] == 1
    assert calls["pings"] == 1
    assert calls["indexes"] == 2

@pytest.mark.asyncio
async def test_close_database_connection_resets_state(monkeypatch):
    calls = {"closed": 0}

    class MockClient:
        async def close(self):
            calls["closed"] += 1

    client = MockClient()

    monkeypatch.setattr(database_service, "_client", client)
    monkeypatch.setattr(
        database_service,
        "_collection",
        object()
    )
    monkeypatch.setattr(
        database_service,
        "_client_loop",
        object()
    )
    monkeypatch.setattr(
        database_service,
        "_indexes_initialized",
        True
    )

    await database_service.close_database_connection()

    assert calls["closed"] == 1
    assert database_service._client is None
    assert database_service._collection is None
    assert database_service._client_loop is None
    assert database_service._indexes_initialized is False

@pytest.mark.asyncio
async def test_database_recovers_after_temporary_failure(monkeypatch):
    calls = {"attempts": 0}

    class MockAdmin:
        async def command(self, command):
            calls["attempts"] += 1

            if calls["attempts"] == 1:
                raise database_service.PyMongoError(
                    "Temporary database failure"
                )

    class MockCollection:
        async def create_index(self, keys, **kwargs):
            pass

        async def find_one(self, query):
            return {
                "vulnerabilities": [{"id": "TEST-RECOVERED"}],
                "expires_at": datetime.now(timezone.utc)
                + timedelta(hours=1)
            }

    collection = MockCollection()

    class MockClient:
        def __init__(self, *args, **kwargs):
            self.admin = MockAdmin()

        def __getitem__(self, database_name):
            return MockDatabase()

        async def close(self):
            pass

    class MockDatabase:
        def __getitem__(self, collection_name):
            return collection

    def mock_client(*args, **kwargs):
        return MockClient(*args, **kwargs)

    monkeypatch.setattr(
        database_service,
        "AsyncMongoClient",
        mock_client
    )
    monkeypatch.setattr(database_service, "_client", None)
    monkeypatch.setattr(database_service, "_collection", None)
    monkeypatch.setattr(database_service, "_client_loop", None)
    monkeypatch.setattr(
        database_service,
        "_indexes_initialized",
        False
    )

    first = await database_service.get_cached_vulnerabilities(
        "example-package",
        "1.0.0",
        "npm"
    )

    assert first is None

    second = await database_service.get_cached_vulnerabilities(
        "example-package",
        "1.0.0",
        "npm"
    )

    assert second == [{"id": "TEST-RECOVERED"}]
    assert calls["attempts"] == 2
    assert database_service._indexes_initialized is True