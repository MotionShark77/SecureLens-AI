import asyncio
import csv
import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from services.dependency_service import scan_dependencies


CURATED_PACKAGES = {
    "npm": {
        # Healthy / recent
        "express": "5.1.0",
        "lodash": "4.17.21",
        "axios": "1.8.4",
        "chalk": "5.4.1",
        "debug": "4.4.0",
        "uuid": "11.1.0",
        "dotenv": "16.4.7",
        "zod": "3.24.2",
        "commander": "13.1.0",
        "dayjs": "1.11.13",
        "semver": "7.7.1",
        "cors": "2.8.5",
        # Older / vulnerable
        "express-legacy": ("express", "4.17.1"),
        "lodash-legacy": ("lodash", "4.17.15"),
        "mongoose-legacy": ("mongoose", "5.13.0"),
        "axios-legacy": ("axios", "0.21.1"),
        "minimist-legacy": ("minimist", "1.2.5"),
        "node-fetch-legacy": ("node-fetch", "2.6.1"),
        "tar-legacy": ("tar", "6.1.0"),
        "semver-legacy": ("semver", "7.3.8"),
        "jsonwebtoken-legacy": ("jsonwebtoken", "8.5.1"),
        "ws-legacy": ("ws", "7.4.5"),
        "handlebars-legacy": ("handlebars", "4.7.6"),
        "ini-legacy": ("ini", "1.3.5"),
    },
    "pypi": {
        # Healthy / recent
        "requests": "2.32.3",
        "fastapi": "0.115.12",
        "pydantic": "2.11.3",
        "httpx": "0.28.1",
        "pytest": "8.3.5",
        "click": "8.1.8",
        "rich": "14.0.0",
        "typer": "0.15.2",
        "numpy": "2.2.4",
        "pandas": "2.2.3",
        # Older / vulnerable
        "requests-legacy": ("requests", "2.25.0"),
        "flask-legacy": ("flask", "1.1.2"),
        "django-legacy": ("django", "3.2.0"),
        "urllib3-legacy": ("urllib3", "1.26.4"),
        "jinja2-legacy": ("jinja2", "2.11.3"),
        "pyyaml-legacy": ("pyyaml", "5.3.1"),
        "pillow-legacy": ("pillow", "8.1.0"),
        "cryptography-legacy": ("cryptography", "3.3.1"),
        "werkzeug-legacy": ("werkzeug", "1.0.1"),
        "aiohttp-legacy": ("aiohttp", "3.7.4"),
    },
    "maven": {
        # Healthy / recent
        "org.slf4j:slf4j-api": "2.0.17",
        "com.google.code.gson:gson": "2.12.1",
        "org.apache.commons:commons-lang3": "3.17.0",
        "com.google.guava:guava": "33.4.0-jre",
        "ch.qos.logback:logback-classic": "1.5.18",
        "junit:junit": "4.13.2",
        "org.junit.jupiter:junit-jupiter-api": "5.12.1",
        "com.fasterxml.jackson.core:jackson-databind": "2.18.3",
        "org.apache.httpcomponents.client5:httpclient5": "5.4.3",
        "io.micrometer:micrometer-core": "1.14.5",
        # Older / vulnerable
        "guava-legacy": ("com.google.guava:guava", "30.0-jre"),
        "log4j-legacy": ("org.apache.logging.log4j:log4j-core", "2.14.1"),
        "jackson-legacy": ("com.fasterxml.jackson.core:jackson-databind", "2.9.8"),
        "spring-core-legacy": ("org.springframework:spring-core", "5.3.18"),
        "commons-collections-legacy": ("commons-collections:commons-collections", "3.2.1"),
        "commons-text-legacy": ("org.apache.commons:commons-text", "1.9"),
        "snakeyaml-legacy": ("org.yaml:snakeyaml", "1.30"),
        "netty-legacy": ("io.netty:netty-handler", "4.1.60.Final"),
        "struts2-legacy": ("org.apache.struts:struts2-core", "2.5.25"),
        "h2-legacy": ("com.h2database:h2", "1.4.200"),
    },
}

SCRIPT_RISK_MAP = {
    "none": 0,
    "review": 1,
    "suspicious": 2,
}

FIELDNAMES = [
    "ecosystem",
    "package_name",
    "version",
    "critical",
    "high",
    "moderate",
    "low",
    "maintenance_score",
    "popularity_score",
    "dependency_health_score",
    "has_repository",
    "has_maintainers",
    "script_risk_level",
    "maintenance_evidence_completeness",
    "trust_score",
    "is_high_risk",
]


async def scan_ecosystem_batches(ecosystem, entries):
    # Split into two batches so same-name packages with different versions don't collide in a dict.
    healthy_batch = {}
    legacy_batch = {}

    for key, value in entries.items():
        if isinstance(value, tuple):
            pkg_name, version = value
            legacy_batch[pkg_name] = version
        else:
            healthy_batch[key] = value

    rows = []
    for batch in (healthy_batch, legacy_batch):
        if not batch:
            continue
        results = await scan_dependencies(batch, ecosystem=ecosystem)
        for item in results:
            if item.get("trust_score") is None or "error" in item:
                print(f"Skipping {ecosystem}:{item.get('name')} ({item.get('error', 'no score')})")
                continue

            critical = int(item.get("critical", 0) or 0)
            high = int(item.get("high", 0) or 0)
            moderate = int(item.get("moderate", 0) or 0)
            low = int(item.get("low", 0) or 0)

            maintenance_score = float(item.get("maintenance_score", 0) or 0)
            popularity_raw = item.get("popularity_score")
            popularity_score = -1.0 if popularity_raw is None else float(popularity_raw)
            dependency_health_score = float(item.get("dependency_health_score", 0) or 0)

            has_repository = 1 if item.get("has_repository") else 0
            has_maintainers = 1 if item.get("has_maintainers") else 0

            script_risk_str = str(
                (item.get("script_security") or {}).get("risk", "none")
            ).lower()
            script_risk_level = SCRIPT_RISK_MAP.get(script_risk_str, 0)

            maintenance_evidence_completeness = float(
                item.get("maintenance_evidence_completeness", 0) or 0
            )
            trust_score = float(item["trust_score"])

            is_high_risk = int(
                critical > 0
                or high > 0
                or script_risk_level == 2
                or trust_score < 60
            )

            rows.append({
                "ecosystem": ecosystem,
                "package_name": item.get("name"),
                "version": item.get("resolved_version") or item.get("version"),
                "critical": critical,
                "high": high,
                "moderate": moderate,
                "low": low,
                "maintenance_score": maintenance_score,
                "popularity_score": popularity_score,
                "dependency_health_score": dependency_health_score,
                "has_repository": has_repository,
                "has_maintainers": has_maintainers,
                "script_risk_level": script_risk_level,
                "maintenance_evidence_completeness": maintenance_evidence_completeness,
                "trust_score": trust_score,
                "is_high_risk": is_high_risk,
            })

    return rows


async def main():
    all_rows = []
    for ecosystem, entries in CURATED_PACKAGES.items():
        print(f"Scanning {len(entries)} {ecosystem} packages...")
        eco_rows = await scan_ecosystem_batches(ecosystem, entries)
        all_rows.extend(eco_rows)
        print(f"Collected {len(eco_rows)} rows for {ecosystem}.")

    output_path = Path(__file__).resolve().parent / "data" / "training_dataset.csv"
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDNAMES)
        writer.writeheader()
        writer.writerows(all_rows)

    positives = sum(row["is_high_risk"] for row in all_rows)
    negatives = len(all_rows) - positives
    print(f"\nSaved {len(all_rows)} rows to {output_path}")
    print(f"Class balance -> 0 (low/moderate risk): {negatives}, 1 (high risk): {positives}")


if __name__ == "__main__":
    asyncio.run(main())
