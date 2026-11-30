# SecureLens AI — IEEE Publication Benchmark Summary

## 1. Dataset Overview
- **Total Packages Evaluated:** 163
- **By Ecosystem:** npm=61, PyPI=52, Maven=50
- **By Category:** healthy=60, unmaintained=39, vulnerable=43, malicious=21
- **Class Balance (`is_high_risk`):** 0=90, 1=73

## 2. Quantitative Baseline Comparisons

### Baseline 1: CVE-Only Scanner vs. SecureLens AI
| Metric | Value |
|---|---|
| Total Risky / Non-Healthy Packages | 114 |
| 0-CVE Risky Packages Missed by CVE-Only | 43 |
| 0-CVE Risky Packages Flagged by SecureLens AI | 4 |
| CVE-Only Detection Rate | 62.28% |
| SecureLens AI Detection Rate | 65.79% |

### Baseline 2: Dynamic Weight Normalization vs. Unnormalized (Missing Popularity = 0)
| Metric | Value |
|---|---|
| Packages Missing Popularity Telemetry | 72 |
| Mean Trust Score (Dynamic Normalization) | 60.12 |
| Mean Trust Score (Unnormalized, Pop=0) | 54.1 |
| Average Point Distortion Prevented | +6.01 pts |
| Max Point Distortion Prevented | +8.19 pts |

## 3. ML Evaluation (RandomForestClassifier, n_estimators=200)

### 5-Fold Stratified Cross-Validation
| Metric | Mean ± Std |
|---|---|
| Accuracy | 0.9939 ± 0.0121 |
| Precision | 1.0000 ± 0.0000 |
| Recall | 0.9867 ± 0.0267 |
| F1-Score | 0.9931 ± 0.0138 |
| ROC-AUC | 0.9952 ± 0.0096 |

### Leave-One-Ecosystem-Out Cross-Validation
| Held-Out Ecosystem | Test N | Accuracy | Precision | Recall | F1-Score | ROC-AUC |
|---|---|---|---|---|---|---|
| npm | 61 | 0.9508 | 1.0000 | 0.9032 | 0.9492 | 0.9323 |
| pypi | 52 | 0.8846 | 1.0000 | 0.7000 | 0.8235 | 0.9492 |
| maven | 50 | 0.4400 | 0.4400 | 1.0000 | 0.6111 | 0.9424 |

### Top 5 Global Mean |SHAP| Features
| Rank | Feature | Mean \|SHAP\| |
|---|---|---|
| 1 | `high` | 0.2458 |
| 2 | `critical` | 0.0913 |
| 3 | `dependency_health_score` | 0.0697 |
| 4 | `popularity_score` | 0.0661 |
| 5 | `moderate` | 0.0388 |

## 4. Refreshed Sample Manifests (Tables I & II)
| Manifest | Ecosystem | Deps | Total Vulns (Direct/Trans) | Risk | Trust Score | Confidence | Cold (ms) | Cached (ms) |
|---|---|---|---|---|---|---|---|---|
| `pom.xml` | maven | 6 | 76 (76/0) | critical | 49.45/100 | 90% | 12317.1 | 8552.7 |
| `pypi_test.txt` | pypi | 7 | 38 (38/0) | critical | 73.11/100 | 100% | 19448.4 | 7927.6 |
| `test_project.json` | npm | 7 | 52 (38/14) | critical | 71.93/100 | 100% | 15956.9 | 8471.8 |

### Top Fix-First Rankings per Manifest
- **`pom.xml`**:
  1. `org.apache.logging.log4j:log4j-core@2.14.1` — priority=critical (score=100), trust=24.17, vulns=8
  2. `com.fasterxml.jackson.core:jackson-databind@2.9.8` — priority=critical (score=100), trust=17.22, vulns=60
  3. `org.yaml:snakeyaml@1.30` — priority=high (score=97.67), trust=36.67, vulns=7
- **`pypi_test.txt`**:
  1. `urllib3@1.26.4` — priority=high (score=97.81), trust=35.94, vulns=22
  2. `pyyaml@5.3.1` — priority=critical (score=55.33), trust=73.36, vulns=2
  3. `requests@2.25.0` — priority=moderate (score=52.82), trust=70.91, vulns=8
- **`test_project.json`**:
  1. `axios@0.21.1` — priority=high (score=95.25), trust=48.77, vulns=24
  2. `lodash@4.17.15` — priority=high (score=93.26), trust=58.68, vulns=5
  3. `ws@7.4.5` — priority=high (score=67.0), trust=79.98, vulns=3
