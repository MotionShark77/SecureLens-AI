import json
import zipfile

from pathlib import Path
from datetime import datetime, timezone
from collections import defaultdict


DATA_DIR = Path(__file__).parent / "data" / "osv"

ECOSYSTEM_ARCHIVES = {
    "npm": "npm.zip",
    "pypi": "PyPI.zip",
    "maven": "Maven.zip"
}


def parse_timestamp(value):
    if not value:
        return None

    try:
        parsed = datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )

        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)

        return parsed.astimezone(timezone.utc)

    except (ValueError, TypeError):
        return None


def classify_advisory(advisory):
    advisory_id = advisory.get("id", "")
    aliases = advisory.get("aliases") or []
    references = advisory.get("references") or []

    reference_urls = [
        reference.get("url", "").lower()
        for reference in references
    ]

    if advisory_id.startswith("MAL-"):
        return "malicious_package"

    if advisory_id.startswith("GSD-"):
        return "security_incident"

    if any(alias.startswith(("CVE-", "GHSA-", "PYSEC-")) for alias in aliases):
        return "conventional_vulnerability"

    if advisory_id.startswith("EEF-") and any(
        alias.startswith("CVE-") for alias in aliases
    ):
        return "conventional_vulnerability"

    if any(
        "oss-fuzz" in url or "bugs.chromium.org/p/oss-fuzz" in url
        for url in reference_urls
    ):
        return "fuzzing_vulnerability"

    if advisory_id.startswith(("CVE-", "GHSA-", "PYSEC-")):
        return "conventional_vulnerability"

    return "unclassified"


def load_osv_advisories():
    advisories = {}

    for ecosystem, archive_name in ECOSYSTEM_ARCHIVES.items():
        archive_path = DATA_DIR / archive_name

        if not archive_path.exists():
            raise FileNotFoundError(
                f"Missing OSV archive: {archive_path}"
            )

        with zipfile.ZipFile(archive_path) as archive:
            for filename in archive.namelist():

                if not filename.endswith(".json"):
                    continue

                try:
                    with archive.open(filename) as file:
                        advisory = json.load(file)

                except (json.JSONDecodeError, OSError):
                    continue

                advisory_id = advisory.get("id")

                if not advisory_id:
                    continue

                affected_packages = []

                for affected in advisory.get("affected", []):
                    package = affected.get("package", {})

                    if package.get("ecosystem", "").lower() != ecosystem:
                        continue

                    affected_packages.append({
                        "name": package.get("name"),
                        "ecosystem": ecosystem,
                        "purl": package.get("purl"),
                        "ranges": affected.get("ranges", []),
                        "versions": affected.get("versions", [])
                    })

                if not affected_packages:
                    continue

                record = advisories.setdefault(
                    advisory_id,
                    {
                        "id": advisory_id,
                        "category": classify_advisory(advisory),
                        "published": parse_timestamp(
                            advisory.get("published")
                        ),
                        "modified": parse_timestamp(
                            advisory.get("modified")
                        ),
                        "withdrawn": parse_timestamp(
                            advisory.get("withdrawn")
                        ),
                        "aliases": set(),
                        "affected_packages": []
                    }
                )

                record["aliases"].update(
                    advisory.get("aliases") or []
                )

                record["affected_packages"].extend(
                    affected_packages
                )

    return list(advisories.values())