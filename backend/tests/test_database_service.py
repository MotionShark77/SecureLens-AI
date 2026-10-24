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