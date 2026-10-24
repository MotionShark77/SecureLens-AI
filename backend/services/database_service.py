import os
import logging
from datetime import datetime, timedelta, timezone

from pymongo import AsyncMongoClient
from pymongo.errors import PyMongoError


logger = logging.getLogger(__name__)

MONGODB_URI = os.getenv(
    "MONGODB_URI",
    "mongodb://localhost:27017"
)
MONGODB_DATABASE = os.getenv(
    "MONGODB_DATABASE",
    "securelens"
)
CACHE_TTL_HOURS = int(
    os.getenv("CACHE_TTL_HOURS", "6")
)

_client = None
_collection = None
_client_loop = None
_indexes_initialized = False


async def get_cache_collection():
    global _client, _collection
    global _client_loop, _indexes_initialized

    import asyncio

    current_loop = asyncio.get_running_loop()

    if _client_loop is not current_loop:
        if _client is not None:
            try:
                await _client.close()
            except Exception:
                pass

        _client = None
        _collection = None
        _client_loop = current_loop
        _indexes_initialized = False

    if _collection is None:
        _client = AsyncMongoClient(
            MONGODB_URI,
            serverSelectionTimeoutMS=1000,
            connectTimeoutMS=1000
        )

        _collection = _client[MONGODB_DATABASE][
            "vulnerability_cache"
        ]

    if not _indexes_initialized:
        await _client.admin.command("ping")

        await _collection.create_index(
            [
                ("ecosystem", 1),
                ("package_name", 1),
                ("version", 1)
            ],
            unique=True
        )

        await _collection.create_index(
            "expires_at",
            expireAfterSeconds=0
        )

        _indexes_initialized = True

    return _collection


async def get_cached_vulnerabilities(
    package_name,
    version,
    ecosystem
):
    try:
        collection = await get_cache_collection()

        now = datetime.now(timezone.utc)

        document = await collection.find_one({
            "package_name": package_name,
            "version": version,
            "ecosystem": ecosystem,
            "expires_at": {"$gt": now}
        })

        logger.info(
            "MongoDB cache lookup: package=%s version=%s ecosystem=%s found=%s",
            package_name,
            version,
            ecosystem,
            document is not None
        )

        if document is None:
            return None

        vulnerabilities = document.get("vulnerabilities")

        if not isinstance(vulnerabilities, list):
            return None

        return vulnerabilities

    except (PyMongoError, RuntimeError, OSError):
        logger.warning(
            "MongoDB cache lookup failed; using OSV directly.",
            exc_info=True
        )
        return None


async def cache_vulnerabilities(
    package_name,
    version,
    ecosystem,
    vulnerabilities
):
    try:
        collection = await get_cache_collection()

        now = datetime.now(timezone.utc)

        await collection.update_one(
            {
                "package_name": package_name,
                "version": version,
                "ecosystem": ecosystem
            },
            {
                "$set": {
                    "package_name": package_name,
                    "version": version,
                    "ecosystem": ecosystem,
                    "vulnerabilities": vulnerabilities,
                    "cached_at": now,
                    "expires_at": now + timedelta(
                        hours=CACHE_TTL_HOURS
                    )
                }
            },
            upsert=True
        )

        return True

    except (PyMongoError, RuntimeError, OSError):
        logger.warning(
            "MongoDB cache write failed.",
            exc_info=True
        )
        return False


async def close_database_connection():
    global _client, _collection
    global _client_loop, _indexes_initialized

    if _client is not None:
        try:
            await _client.close()
        finally:
            _client = None
            _collection = None
            _client_loop = None
            _indexes_initialized = False
