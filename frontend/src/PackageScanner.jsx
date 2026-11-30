import { useState } from 'react'
import './PackageScanner.css'

const API_BASE = 'http://127.0.0.1:8000'

function PackageScanner() {
  const [ecosystem, setEcosystem] = useState('npm')
  const [packageName, setPackageName] = useState('')
  const [result, setResult] = useState(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [showDescription, setShowDescription] = useState(false)

  const scanPackage = async (event) => {
    event.preventDefault()

    if (!packageName.trim()) {
      setError('Enter a package name.')
      return
    }

    setLoading(true)
    setError('')
    setResult(null)

    try {
      const response = await fetch(
        `${API_BASE}/scan/ecosystem/${ecosystem}/${encodeURI(packageName.trim())}`
      )

      const data = await response.json()

      if (!response.ok) {
        throw new Error(data.detail || 'Package scan failed.')
      }
      setShowDescription(false)
      setResult(data)
    } catch (err) {
      setError(err.message || 'Could not connect to the backend.')
    } finally {
      setLoading(false)
    }
  }

  return (
    <section className="package-scanner">
      <div className="scanner-heading">
        <span className="section-label">INDIVIDUAL ANALYSIS</span>
        <h2>Package Scanner</h2>
        <p>
          Analyze an individual open-source dependency for security,
          maintenance and dependency-health risks.
        </p>
      </div>

      <form className="package-form" onSubmit={scanPackage}>
        <div className="form-group">
          <label htmlFor="ecosystem">Package Ecosystem</label>

          <select
            id="ecosystem"
            value={ecosystem}
            onChange={(event) => {
              setEcosystem(event.target.value)
              setResult(null)
              setError('')
            }}
          >
            <option value="npm">npm</option>
            <option value="pypi">PyPI</option>
            <option value="maven">Maven</option>
          </select>
        </div>

        <div className="form-group package-input">
          <label htmlFor="packageName">Package Name</label>

          <input
            id="packageName"
            type="text"
            placeholder={
              ecosystem === 'npm'
                ? 'express'
                : ecosystem === 'pypi'
                  ? 'requests'
                  : 'org.apache.commons:commons-lang3'
            }
            value={packageName}
            onChange={(event) => setPackageName(event.target.value)}
          />
        </div>

        <button type="submit" disabled={loading}>
          {loading ? 'Analyzing...' : 'Scan Package'}
        </button>
      </form>

      {error && <div className="package-error">{error}</div>}

      {loading && (
        <div className="package-loading">
          Analyzing package metadata and security signals...
        </div>
      )}

      {result && (
        <div className="package-results">
          <div className="package-header">
            <div>
              <span className="section-label">SCAN RESULTS</span>
              <h3>{result.package.name}</h3>
              <p>
                {result.package.ecosystem.toUpperCase()} ·
                Version {result.package.version}
              </p>
              {result.package.description && (
                <div className="package-description">
                    <p className={showDescription ? 'expanded' : 'collapsed'}>
                    {result.package.description}
                    </p>

                    {result.package.description.length > 180 && (
                    <button
                        type="button"
                        className="description-toggle"
                        onClick={() => setShowDescription(!showDescription)}
                    >
                        {showDescription ? 'Show Less' : 'Read More'}
                    </button>
                    )}
                </div>
                )}
            </div>

            <div className="package-trust-score">
              <span>TRUST SCORE</span>
              <strong>
                {result.security.trust_score ?? 'N/A'}
              </strong>
              <small>/100</small>
              <span
                className={`trust-risk ${(
                    result.security.trust_risk || 'unknown'
                ).toLowerCase()}`}
                >
                {result.security.trust_risk ?? 'Unknown'} Risk
                </span>
            </div>
          </div>

          <div className="package-stats">
            <div className="package-stat">
              <span>Vulnerabilities</span>
              <strong>{result.security.total_vulnerabilities}</strong>
            </div>

            <div className="package-stat">
              <span>Security Risk</span>
              <strong>{result.security.risk}</strong>
            </div>

            <div className="package-stat">
              <span>Evidence Completeness</span>
              <strong>
                {result.maintenance_evidence_completeness ?? 'N/A'}%
              </strong>
            </div>
          </div>

          <div className="package-section">
            <h4>Trust Score Breakdown</h4>

            <div className="package-score-grid">
              {Object.entries(result.scores || {}).map(([key, value]) => (
                <div className="package-score" key={key}>
                    <span>
                        {key.replaceAll('_', ' ').replace(/\b\w/g, c => c.toUpperCase())}
                    </span>

                    <strong>
                        {value !== null && value !== undefined
                        ? `${value}/100`
                        : 'Not Available'}
                    </strong>

                    {value !== null && value !== undefined && (
                        <div className="score-track">
                        <div
                            className="score-fill"
                            style={{
                            width: `${Math.max(0, Math.min(100, Number(value)))}%`
                            }}
                        />
                        </div>
                    )}
                    </div>
              ))}
            </div>
          </div>

          <div className="package-section">
            <h4>Vulnerability Severity</h4>

            <div className="package-severity">
              {['critical', 'high', 'moderate', 'low', 'unknown'].map(level => (
                <div key={level}>
                  <span>{level}</span>
                  <strong>{result.security[level] ?? 0}</strong>
                </div>
              ))}
            </div>
          </div>

          {result.explanation?.length > 0 && (
            <div className="package-section">
              <h4>Why This Score?</h4>

              <ul className="package-explanation">
                {result.explanation.map((item, index) => (
                  <li key={index}>{item}</li>
                ))}
              </ul>
            </div>
          )}

          {result.ml_assessment && (
            <div className="package-section">
              <div className="ml-assessment-header">
                <h4>AI Risk Assessment (ML + SHAP)</h4>
                <span
                  className={`ml-prediction-badge ${
                    result.ml_assessment.prediction === 'high_risk'
                      ? 'high-risk'
                      : 'low-risk'
                  }`}
                >
                  {result.ml_assessment.prediction === 'high_risk'
                    ? 'HIGH RISK'
                    : 'LOW RISK'}{' '}
                  ({result.ml_assessment.risk_probability}%)
                </span>
              </div>

              {result.ml_assessment.top_factors?.length > 0 && (
                <div className="ml-factors">
                  {result.ml_assessment.top_factors.map((factor, index) => (
                    <div className="ml-factor-item" key={index}>
                      <div>
                        <strong>{factor.feature}</strong>
                        <span className="ml-factor-value">
                          Value: {factor.value}
                        </span>
                      </div>
                      <span
                        className={`ml-factor-impact ${
                          factor.direction === 'increases_risk'
                            ? 'increases'
                            : 'reduces'
                        }`}
                      >
                        {factor.direction === 'increases_risk'
                          ? 'Increases risk'
                          : 'Reduces risk'}{' '}
                        ({factor.impact > 0 ? `+${factor.impact}` : factor.impact})
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {result.script_security && (
            <div className="package-section">
              <h4>Script Security</h4>

              <p>
                Risk: <strong>{result.script_security.risk}</strong>
              </p>

              <p>
                Lifecycle scripts detected:{' '}
                {result.script_security.has_lifecycle_scripts ? 'Yes' : 'No'}
              </p>

              {result.script_security.reasons?.map((reason, index) => (
                <p key={index}>{reason}</p>
              ))}
            </div>
          )}

          {result.vulnerabilities?.length > 0 && (
            <div className="package-section">
              <details className="package-details">
                <summary>
                  Vulnerability Details ({result.vulnerabilities.length})
                </summary>

                <div className="package-details-list">
                  {result.vulnerabilities.map((vulnerability, index) => (
                    <div className="package-vulnerability" key={index}>
                      <strong>{vulnerability.id || 'Unknown ID'}</strong>
                      <span>{vulnerability.severity || 'Unknown severity'}</span>
                      <p>{vulnerability.summary || 'No summary available'}</p>
                      {vulnerability.details && <p>{vulnerability.details}</p>}
                    </div>
                  ))}
                </div>
              </details>
            </div>
          )}

          {result.remediation?.length > 0 && (
            <div className="package-section">
              <details className="package-details">
                <summary>
                  Recommended Remediation ({result.remediation.length})
                </summary>

                <div className="package-details-list">
                  {result.remediation.map((item, index) => (
                    <div className="package-vulnerability" key={index}>
                      <strong>{item.vulnerability_id}</strong>
                      <p>{item.action}</p>
                      {item.fixed_version && (
                        <p>Fixed version: {item.fixed_version}</p>
                      )}
                    </div>
                  ))}
                </div>
              </details>
            </div>
          )}
        </div>
      )}
    </section>
  )
}

export default PackageScanner