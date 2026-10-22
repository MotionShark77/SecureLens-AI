import { useState } from 'react'
import './App.css'

function App() {
  const [file, setFile] = useState(null)
  const [result, setResult] = useState(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [showDetails, setShowDetails] = useState(false)
  const [dependencyFilter, setDependencyFilter] = useState('all')

  const handleFileChange = (event) => {
    setFile(event.target.files[0])
    setResult(null)
    setError('')
    setShowDetails(false)
  }

  const scanProject = async () => {
    if (!file) {
      setError('Please select a JSON file first.')
      return
    }

    setLoading(true)
    setResult(null)
    setError('')
    setShowDetails(false)

    const formData = new FormData()
    formData.append('file', file)

    try {
      const response = await fetch(
        'http://127.0.0.1:8000/upload-package?detail=true',
        {
          method: 'POST',
          body: formData
        }
      )

      const data = await response.json()

      if (!response.ok) {
        throw new Error(data.detail || 'Scan failed.')
      }

      if (data.error) {
        setError(data.error)
      } else {
        setResult(data)
      }
    } catch (err) {
      setError('Could not connect to the backend.')
      console.error(err)
    }

    setLoading(false)
  }

  return (
    <div className="app">
      <h1>SecureLens AI</h1>

      <h2>AI-Powered Dependency Security Scanner</h2>

      <h3>Scan Your Project</h3>

      <p>
        Upload your project configuration file to scan dependencies for known vulnerabilities.
        Supported formats: `package.json`, `requirements.txt`, and `pom.xml`.
      </p>

      <input
        type="file"
        onChange={handleFileChange}
      />

      <button onClick={scanProject} disabled={loading}>
        {loading ? 'Scanning...' : 'Scan Project'}
      </button>

      {error && (
        <p className="error">
          {error}
        </p>
      )}

      {result && (
        <div className="result">
          <h2>Security Summary</h2>

          <div className="summary">
            <div className="card">
              <h3>Risk</h3>
              <p>{result.project?.risk}</p>
            </div>

          <div className="card">
            <h3>Total Dependencies</h3>
            <p>{result.project?.total_dependencies}</p>
          </div>

          <div className="card">
            <h3>Total Vulnerabilities</h3>
            <p>{result.project?.total_vulnerabilities}</p>
          </div>

          <div className="card">
            <h3>Project Trust Score</h3>
            <p>
              {result.project.trust_score ?? 'N/A'}/100
            </p>
          </div>

          <div className="card">
            <h3>Confidence</h3>
            <p>
              {result.project.confidence ?? 'N/A'}%
            </p>
          </div>
        </div>

          <div className="severity">
            <h3>Severity</h3>

            <p>Critical: {result.severity?.critical || 0}</p>
            <p>High: {result.severity?.high || 0}</p>
            <p>Moderate: {result.severity?.moderate || 0}</p>
            <p>Low: {result.severity?.low || 0}</p>
          </div>

                    <div className="top-risks">
            <h3>Top Risk Dependencies</h3>

            {result.dependencies
              ?.slice()
              .sort((a, b) => (a.trust_score ?? 0) - (b.trust_score ?? 0))
              .slice(0, 5)
              ?.filter(
                dependency =>
                  dependencyFilter === 'all' ||
                  dependency.type === dependencyFilter
              )
              .map((dependency, index) => (
                <div className="risk-item" key={index}>
                  <div>
                    <strong>{dependency.name}</strong>
                    <span>
                      {dependency.total_vulnerabilities ?? 0} vulnerabilities
                    </span>
                  </div>

                  <div className="risk-score">
                    {dependency.trust_score ?? 'N/A'}/100
                  </div>
                </div>
              ))}
          </div>

                    <div className="recommendations">
            <h3>Project Recommendations</h3>

            {result.severity?.critical > 0 && (
              <div className="recommendation">
                <strong>Critical vulnerabilities detected</strong>
                <p>
                  Address the {result.severity.critical} critical
                  vulnerability(s) first.
                </p>
              </div>
            )}

            {result.severity?.high > 0 && (
              <div className="recommendation">
                <strong>High-severity vulnerabilities detected</strong>
                <p>
                  Review and remediate the {result.severity.high}
                  high-severity vulnerability(s).
                </p>
              </div>
            )}

            {result.dependencies?.some(
              dependency => dependency.remediation?.length > 0
            ) && (
              <div className="recommendation">
                <strong>Updates are available</strong>
                <p>
                  Several dependencies have known vulnerabilities
                  with available remediation information.
                  Review the recommended fixed versions.
                </p>
              </div>
            )}

            {result.dependencies?.some(
              dependency => (dependency.trust_score ?? 100) < 60
            ) && (
              <div className="recommendation">
                <strong>Review low-trust dependencies</strong>
                <p>
                  Some dependencies have a Trust Score below 60.
                  Review their vulnerability, maintenance and
                  dependency-health indicators.
                </p>
              </div>
            )}

            {result.severity?.critical === 0 &&
              result.severity?.high === 0 && (
                <div className="recommendation">
                  <strong>No critical or high-severity vulnerabilities detected</strong>
                  <p>
                    Continue monitoring dependency health and
                    keep dependencies updated.
                  </p>
                </div>
              )}
          </div>

                    <div className="fix-first">
            <h3>Fix First</h3>

            {result.dependencies
              ?.slice()
              .sort(
                (a, b) =>
                  (b.priority_score ?? 0) -
                  (a.priority_score ?? 0)
              )
              .slice(0, 5)
              .map((dependency, index) => (
                <div className="fix-item" key={index}>
                  <div className="fix-info">
                    <strong>
                      {index + 1}. {dependency.name}
                    </strong>

                    <span>
                      {dependency.total_vulnerabilities ?? 0}{' '}
                      vulnerabilities
                    </span>
                  </div>

                  <div className="fix-priority">
                    <strong>
                      {dependency.priority ?? 'none'}
                    </strong>

                    <span>
                      {dependency.priority_score ?? 0}/100
                    </span>
                  </div>
                </div>
              ))}
          </div>

                    <div className="dependency-types">
            <h3>Dependency Types</h3>

            <div className="dependency-type-summary">
              <div>
                <strong>Production</strong>
                <span>
                  {result.dependencies?.filter(
                    dependency => dependency.type === 'production'
                  ).length ?? 0}
                </span>
              </div>

              <div>
                <strong>Development</strong>
                <span>
                  {result.dependencies?.filter(
                    dependency => dependency.type === 'development'
                  ).length ?? 0}
                </span>
              </div>
            </div>

            <div className="dependency-filter">
              <button
                className={dependencyFilter === 'all' ? 'active' : ''}
                onClick={() => setDependencyFilter('all')}
              >
                All
              </button>

              <button
                className={dependencyFilter === 'production' ? 'active' : ''}
                onClick={() => setDependencyFilter('production')}
              >
                Production
              </button>

              <button
                className={dependencyFilter === 'development' ? 'active' : ''}
                onClick={() => setDependencyFilter('development')}
              >
                Development
              </button>
            </div>
          </div>

          <button
            onClick={() => setShowDetails(!showDetails)}
          >
            {showDetails ? 'Hide Detailed Report' : 'View Detailed Report'}
          </button>

          {showDetails && (
            <div className="details">
              <h2>Detailed Report</h2>

              {result.dependencies?.map((dependency, index) => (
                <div className="dependency" key={index}>
                  <h3>{dependency.name}</h3>

                  <p>
                    <strong>Version:</strong>{' '}
                    {dependency.version}
                  </p>

                  <p>
                    <strong>Type:</strong>{' '}
                    {dependency.type}
                  </p>

                  <p>
                    <strong>Risk:</strong>{' '}
                    {dependency.risk}
                  </p>

                  <div className="trust-score">
                    <strong>Dependency Trust Score:</strong>
                    <span>
                      {dependency.trust_score ?? 'N/A'}/100
                    </span>
                  </div>

                  <div className="score-breakdown">

                    <h4>Trust Score Breakdown</h4>

                    <div className="score-item">
                      <span>Vulnerability Score</span>
                      <strong>
                        {dependency.vulnerability_score ?? 'N/A'}/100
                      </strong>
                    </div>

                    <div className="score-item">
                      <span>Maintenance Score</span>
                      <strong>
                        {dependency.maintenance_score ?? 'N/A'}/100
                      </strong>
                    </div>

                    <div className="score-item">
                      <span>Popularity Score</span>
                      <strong>
                        {dependency.popularity_score ?? 'N/A'}/100
                      </strong>
                    </div>

                    <div className="score-item">
                      <span>Dependency Health</span>
                      <strong>
                        {dependency.dependency_health_score ?? 'N/A'}/100
                      </strong>
                    </div>

                    <div className="score-item">
                      <span>Monthly Downloads</span>
                      <strong>
                        {dependency.downloads?.toLocaleString() ?? 'N/A'}
                      </strong>
                    </div>

                  </div>

                  {dependency.explanation?.length > 0 && (
                    <details className="explanation">
                      <summary>Why this score?</summary>

                      <ul>
                        {dependency.explanation.map((reason, reasonIndex) => (
                          <li key={reasonIndex}>
                            {reason}
                          </li>
                        ))}
                      </ul>
                    </details>
                  )}

                  {dependency.remediation?.length > 0 && (
                    <details className="remediation">
                      <summary>Remediation</summary>

                      <div className="remediation-list">
                        {dependency.remediation.map((item, remediationIndex) => (
                          <div
                            className="remediation-item"
                            key={remediationIndex}
                          >
                            <p>
                              <strong>Vulnerability:</strong>{' '}
                              {item.vulnerability_id}
                            </p>

                            <p>
                              <strong>Severity:</strong>{' '}
                              {item.severity}
                            </p>

                            <p>
                              <strong>Recommended Action:</strong>{' '}
                              {item.action}
                            </p>

                            {item.fixed_version && (
                              <p>
                                <strong>Fixed Version:</strong>{' '}
                                {item.fixed_version}
                              </p>
                            )}
                          </div>
                        ))}
                      </div>
                    </details>
                  )}

                  <p>
                    <strong>Vulnerabilities:</strong>{' '}
                    {dependency.total_vulnerabilities}
                  </p>
                  {dependency.vulnerabilities?.length > 0 && (
                    <div className="vulnerabilities">
                      <h4>Vulnerability Details</h4>

                      {dependency.vulnerabilities.map((vulnerability, vulnIndex) => (
                        <div className="vulnerability" key={vulnIndex}>
                         <p>
                            <strong>ID:</strong>{' '}
                            {vulnerability.id || 'Unknown'}
                          </p>

                          <p>
                            <strong>Severity:</strong>{' '}
                            {vulnerability.severity || 'Unknown'}
                          </p>

                          <p>
                            <strong>Summary:</strong>{' '}
                            {vulnerability.summary || 'No summary available'}
                          </p>

                          <p>
                            <strong>Details:</strong>{' '}
                            {vulnerability.details || 'No details available'}
                          </p>

                          <p>
                            <strong>Affected Range:</strong>{' '}
                            {vulnerability.affected_range?.join(', ') || 'Not available'}
                          </p>

                          <p>
                            <strong>Fixed Version:</strong>{' '}
                            {vulnerability.fixed_version || 'No fixed version available'}
                          </p>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  )
}

export default App