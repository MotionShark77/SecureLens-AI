from fastapi.testclient import TestClient

from main import app
from services.sbom_service import generate_cyclonedx_sbom


client = TestClient(app)


def test_generate_cyclonedx_sbom_npm():
    scan_result = {
        "project": {
            "name": "my-node-app",
            "ecosystem": "npm",
            "total_dependencies": 1,
            "total_vulnerabilities": 1,
        },
        "dependencies": [
            {
                "name": "lodash",
                "version": "^4.17.20",
                "resolved_version": "4.17.20",
                "type": "production",
                "trust_score": 62.5,
                "risk": "high",
                "vulnerabilities": [
                    {
                        "id": "GHSA-35jh-r3h4-6jhm",
                        "summary": "Command Injection in lodash",
                        "severity": "high",
                    }
                ],
            }
        ],
        "transitive_analysis": {"dependencies": []},
    }

    sbom = generate_cyclonedx_sbom(scan_result)

    assert sbom["bomFormat"] == "CycloneDX"
    assert sbom["specVersion"] == "1.5"
    assert sbom["version"] == 1
    assert sbom["serialNumber"].startswith("urn:uuid:")
    assert sbom["metadata"]["timestamp"]
    assert sbom["metadata"]["tools"] == [
        {"name": "SecureLens AI", "version": "1.0.0"}
    ]
    assert sbom["metadata"]["component"] == {
        "type": "application",
        "name": "my-node-app",
    }

    assert len(sbom["components"]) == 1
    comp = sbom["components"][0]
    assert comp["type"] == "library"
    assert comp["name"] == "lodash"
    assert comp["version"] == "4.17.20"
    assert comp["purl"] == "pkg:npm/lodash@4.17.20"
    assert comp["bom-ref"] == "pkg:npm/lodash@4.17.20"
    assert comp["properties"] == [
        {"name": "securelens:trust_score", "value": "62.5"},
        {"name": "securelens:risk_level", "value": "high"},
        {"name": "securelens:scope", "value": "production"},
    ]

    assert len(sbom["vulnerabilities"]) == 1
    vuln = sbom["vulnerabilities"][0]
    assert vuln["id"] == "GHSA-35jh-r3h4-6jhm"
    assert vuln["ratings"] == [{"severity": "high"}]
    assert vuln["affects"] == [{"ref": "pkg:npm/lodash@4.17.20"}]


def test_generate_cyclonedx_sbom_pypi_with_transitive():
    scan_result = {
        "project": {
            "name": "requirements.txt",
            "ecosystem": "pypi",
        },
        "dependencies": [
            {
                "name": "requests",
                "resolved_version": "2.31.0",
                "type": "production",
                "trust_score": 88,
                "risk": "safe",
                "vulnerabilities": [],
            }
        ],
        "transitive_analysis": {
            "dependencies": [
                {
                    "name": "urllib3",
                    "version": "1.26.15",
                    "ecosystem": "pypi",
                    "risk": "moderate",
                    "vulnerabilities": [
                        {
                            "id": "GHSA-v845-jxx5-vc9f",
                            "severity": "moderate",
                        }
                    ],
                }
            ]
        },
    }

    sbom = generate_cyclonedx_sbom(scan_result)

    assert len(sbom["components"]) == 2

    direct_comp = sbom["components"][0]
    assert direct_comp["purl"] == "pkg:pypi/requests@2.31.0"
    assert {"name": "securelens:scope", "value": "production"} in direct_comp["properties"]

    trans_comp = sbom["components"][1]
    assert trans_comp["purl"] == "pkg:pypi/urllib3@1.26.15"
    assert trans_comp["properties"] == [
        {"name": "securelens:trust_score", "value": "N/A"},
        {"name": "securelens:risk_level", "value": "moderate"},
        {"name": "securelens:scope", "value": "transitive"},
    ]

    assert len(sbom["vulnerabilities"]) == 1
    assert sbom["vulnerabilities"][0]["id"] == "GHSA-v845-jxx5-vc9f"
    assert sbom["vulnerabilities"][0]["ratings"] == [{"severity": "medium"}]
    assert sbom["vulnerabilities"][0]["affects"] == [{"ref": "pkg:pypi/urllib3@1.26.15"}]


def test_generate_cyclonedx_sbom_maven():
    scan_result = {
        "project": {
            "name": "demo-service",
            "ecosystem": "maven",
        },
        "dependencies": [
            {
                "name": "org.apache.logging.log4j:log4j-core",
                "resolved_version": "2.14.1",
                "type": "production",
                "trust_score": 30,
                "risk": "critical",
                "vulnerabilities": [
                    {
                        "id": "GHSA-jfh8-c2jp-5v3q",
                        "severity": "critical",
                    }
                ],
            }
        ],
    }

    sbom = generate_cyclonedx_sbom(scan_result)

    assert len(sbom["components"]) == 1
    comp = sbom["components"][0]
    assert comp["purl"] == "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
    assert comp["bom-ref"] == "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
    assert comp["properties"] == [
        {"name": "securelens:trust_score", "value": "30"},
        {"name": "securelens:risk_level", "value": "critical"},
        {"name": "securelens:scope", "value": "production"},
    ]

    assert sbom["vulnerabilities"][0]["ratings"] == [{"severity": "critical"}]
    assert sbom["vulnerabilities"][0]["affects"] == [
        {"ref": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}
    ]


def test_export_sbom_endpoint():
    payload = {
        "project": {"name": "api-test", "ecosystem": "npm"},
        "dependencies": [
            {
                "name": "express",
                "resolved_version": "4.18.2",
                "type": "production",
                "trust_score": 91,
                "risk": "safe",
                "vulnerabilities": [],
            }
        ],
    }

    response = client.post("/export/sbom", json=payload)

    assert response.status_code == 200
    data = response.json()
    assert data["bomFormat"] == "CycloneDX"
    assert data["specVersion"] == "1.5"
    assert data["components"][0]["purl"] == "pkg:npm/express@4.18.2"
