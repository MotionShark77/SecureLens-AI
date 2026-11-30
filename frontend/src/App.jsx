import { useState } from 'react'
import './App.css'
import PackageScanner from './PackageScanner.jsx'

function App() {
  const [file, setFile] = useState(null)
  const [result, setResult] = useState(null)
  const [loading, setLoading] = useState(false)
  const [sbomLoading, setSbomLoading] = useState(false)
  const [error, setError] = useState('')
  const [showDetails, setShowDetails] = useState(false)
  const [dependencyFilter, setDependencyFilter] = useState('all')
  const [searchTerm, setSearchTerm] = useState('')
  const [sortBy, setSortBy] = useState('trust_score')
  const [sortOrder, setSortOrder] = useState('asc')
  const [expandedDependencies, setExpandedDependencies] = useState({})

  const filteredDependencies = (result?.dependencies || [])
    .filter(dependency => {
      const matchesSearch = dependency.name
        .toLowerCase()
        .includes(searchTerm.toLowerCase())

      const matchesType =
        dependencyFilter === 'all' ||
        dependency.type === dependencyFilter

      return matchesSearch && matchesType
    })
    .sort((a, b) => {
      const valueA = a[sortBy] ?? (sortOrder === 'asc' ? Infinity : -Infinity)
      const valueB = b[sortBy] ?? (sortOrder === 'asc' ? Infinity : -Infinity)

      return sortOrder === 'asc'
        ? valueA - valueB
        : valueB - valueA
    })

  const toggleDependency = name => {
    setExpandedDependencies(previous => ({
      ...previous,
      [name]: !previous[name]
    }))
  }

  const handleFileChange = (event) => {
    setFile(event.target.files[0])
    setResult(null)
    setError('')
    setShowDetails(false)
  }

  const scanProject = async () => {
    if (!file) {
      setError('Please select a project manifest first.')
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
      setError(err.message || 'Could not connect to the backend.')
      console.error(err)
    }

    setLoading(false)
  }

  const triggerJsonDownload = (payload, filename) => {
    const blob = new Blob([JSON.stringify(payload, null, 2)], {
      type: 'application/json'
    })
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = filename
    document.body.appendChild(link)
    link.click()
    document.body.removeChild(link)
    URL.revokeObjectURL(url)
  }

  const exportJsonReport = () => {
    if (!result) return
    const ecosystem = (result.project?.ecosystem || 'project').toLowerCase()
    triggerJsonDownload(result, `securelens-report-${ecosystem}.json`)
  }

  const downloadCycloneDxSbom = async () => {
    if (!result) return
    setSbomLoading(true)
    setError('')

    try {
      const response = await fetch('http://127.0.0.1:8000/export/sbom', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json'
        },
        body: JSON.stringify(result)
      })

      const sbom = await response.json()

      if (!response.ok) {
        throw new Error(sbom.detail || 'SBOM export failed.')
      }

      const ecosystem = (result.project?.ecosystem || 'project').toLowerCase()
      triggerJsonDownload(sbom, `securelens-sbom-${ecosystem}.json`)
    } catch (err) {
      setError(err.message || 'Could not export CycloneDX SBOM.')
      console.error(err)
    } finally {
      setSbomLoading(false)
    }
  }

  return (
    <div className="app">
      <h1>SecureLens AI</h1>

      <h2>Software Supply Chain Dependency Security Analyzer</h2>

      <h3>Scan Your Project</h3>

      <p>
        Upload your project configuration file to scan dependencies for known vulnerabilities.
        Supported formats: <code>package.json</code>, <code>package-lock.json</code>,{' '}
        <code>requirements.txt</code>, and <code>pom.xml</code>.
      </p>

      <input
        type="file"
        accept=".json,.txt,.xml"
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
          <div className="result-header">
            <h2>Security Summary</h2>
            <div className="export-actions">
              <button
                type="button"
                className="export-btn"
                onClick={exportJsonReport}
              >
                Export JSON Report
              </button>
              <button
                type="button"
                className="export-btn export-btn-secondary"
                onClick={downloadCycloneDxSbom}
                disabled={sbomLoading}
              >
                {sbomLoading ? 'Generating SBOM...' : 'Download CycloneDX SBOM'}
              </button>
            </div>
          </div>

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

          <div className="project-analysis">
            <h3>Vulnerability Analysis</h3>

            <div className="analysis-grid">
              <div className="analysis-card">
                <h4>Direct Vulnerabilities</h4>
                <strong>
                  {result.project?.direct_vulnerabilities ?? 0}
                </strong>
              </div>

              <div className="analysis-card">
                <h4>Transitive Vulnerabilities</h4>
                <strong>
                  {result.project?.transitive_vulnerabilities ?? 0}
                </strong>
              </div>

              <div className="analysis-card">
                <h4>Direct Dependencies</h4>
                <strong>{result.dependency_graph?.roots?.length ?? 0}</strong>
              </div>

              <div className="analysis-card">
                <h4>Transitive Dependencies</h4>
                <strong>
                  {result.transitive_analysis?.scanned_dependencies ?? 0}
                </strong>
              </div>
            </div>

            <h3>Dependency Graph Health</h3>

            {(() => {
              const graph = result.dependency_graph || {}
              const metrics = Object.values(graph.metrics || {})
              const nodes = graph.nodes || {}

              const maximumDepth = metrics.length
                ? Math.max(...metrics.map(item => item.depth ?? 0))
                : 0

              const cycles = metrics.filter(item => item.has_cycle).length

              return (
                <div className="analysis-grid">
                  <div className="analysis-card">
                    <h4>Total Graph Nodes</h4>
                    <strong>{Object.keys(nodes).length}</strong>
                  </div>

                  <div className="analysis-card">
                    <h4>Maximum Dependency Depth</h4>
                    <strong>{maximumDepth}</strong>
                  </div>

                  <div className="analysis-card">
                    <h4>Detected Cycles</h4>
                    <strong>{cycles}</strong>
                  </div>

                  <div className="analysis-card">
                    <h4>Unresolved Dependencies</h4>
                    <strong>{result.unresolved_dependencies?.length ?? 0}</strong>
                  </div>
                </div>
              )
            })()}

            {(() => {
              const vulnerableTransitive = (
                result.transitive_analysis?.dependencies || []
              ).filter(dep => (dep.total_vulnerabilities ?? 0) > 0)

              return (
                <details className="transitive-vulnerabilities">
                  <summary>
                    Transitive Vulnerabilities ({vulnerableTransitive.length}{' '}
                    vulnerable package{vulnerableTransitive.length === 1 ? '' : 's'})
                  </summary>

                  {vulnerableTransitive.length === 0 ? (
                    <p className="transitive-empty">
                      No vulnerable transitive dependencies detected.
                    </p>
                  ) : (
                    <div className="transitive-list">
                      {vulnerableTransitive.map((dep, index) => (
                        <div
                          className="transitive-item"
                          key={`${dep.name}-${dep.version}-${index}`}
                        >
                          <div className="transitive-header">
                            <div>
                              <strong>{dep.name}</strong>{' '}
                              <span className="transitive-version">
                                {dep.version || 'N/A'}
                              </span>
                            </div>
                            <div className="transitive-meta">
                              <span
                                className={`risk-badge ${(
                                  dep.risk || 'unknown'
                                ).toLowerCase()}`}
                              >
                                {dep.risk || 'unknown'}
                              </span>
                              <span className="transitive-count">
                                {dep.total_vulnerabilities} vulnerabilit
                                {dep.total_vulnerabilities === 1 ? 'y' : 'ies'}
                              </span>
                            </div>
                          </div>

                          {dep.vulnerabilities?.length > 0 && (
                            <div className="transitive-vuln-list">
                              {dep.vulnerabilities.map((vuln, vulnIndex) => (
                                <div
                                  className="transitive-vuln"
                                  key={`${vuln.id || 'vuln'}-${vulnIndex}`}
                                >
                                  <div className="transitive-vuln-top">
                                    <strong>{vuln.id || 'Unknown ID'}</strong>
                                    <span>
                                      {vuln.severity || 'Unknown severity'}
                                    </span>
                                  </div>
                                  <p>{vuln.summary || 'No summary available'}</p>
                                  {vuln.fixed_version && (
                                    <p className="transitive-fixed">
                                      <strong>Fixed in:</strong>{' '}
                                      {vuln.fixed_version}
                                    </p>
                                  )}
                                </div>
                              ))}
                            </div>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </details>
              )
            })()}
          </div>

                    <div className="top-risks">
            <h3>Lowest Trust Score Dependencies</h3>

            {result.dependencies
              ?.filter(
                dependency =>
                  dependencyFilter === 'all' ||
                  dependency.type === dependencyFilter
              )
              .sort((a, b) => (a.trust_score ?? 0) - (b.trust_score ?? 0))
              .slice(0, 5)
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
                  Review and remediate the {result.severity.high} high-severity
                  vulnerability(s).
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
            {!result.dependencies?.some(
              dependency => (dependency.priority_score ?? 0) > 0
            ) && (
              <p>No dependencies currently require remediation.</p>
            )}

            {result.dependencies
              ?.filter(dependency => (dependency.priority_score ?? 0) > 0)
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

            <div className="dependency-tools">
              <input
                type="text"
                placeholder="Search dependencies..."
                value={searchTerm}
                onChange={event => setSearchTerm(event.target.value)}
              />

              <select
                value={sortBy}
                onChange={event => setSortBy(event.target.value)}
              >
                <option value="trust_score">Trust Score</option>
                <option value="total_vulnerabilities">Vulnerability Count</option>
                <option value="maintenance_score">Maintenance Score</option>
                <option value="popularity_score">Popularity Score</option>
                <option value="downloads">Monthly Downloads</option>
              </select>

              <button
                onClick={() =>
                  setSortOrder(current =>
                    current === 'asc' ? 'desc' : 'asc'
                  )
                }
              >
                {sortOrder === 'asc' ? 'Ascending ↑' : 'Descending ↓'}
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
              <h2>Dependency Inventory</h2>

              {filteredDependencies.length === 0 ? (
                <p className="empty-state">
                  No dependencies match your search.
                </p>
              ) : (
                filteredDependencies.map(dependency => (
                  <div className="dependency" key={dependency.name}>
                    <button
                      className="dependency-toggle"
                      onClick={() => toggleDependency(dependency.name)}
                      aria-expanded={!!expandedDependencies[dependency.name]}
                    >
                      <span>{dependency.name}</span>

                      <span>
                        {dependency.trust_score ?? 'N/A'}/100
                      </span>

                      <span>
                        {expandedDependencies[dependency.name]
                          ? '− Hide Details'
                          : '+ View Details'}
                      </span>
                    </button>

                    {expandedDependencies[dependency.name] && (
                      <div className="dependency-content">
                        <p>
                          <strong>Version:</strong> {dependency.version}
                        </p>

                        <p>
                          <strong>Type:</strong> {dependency.type}
                        </p>

                        <p>
                          <strong>Risk:</strong> {dependency.risk}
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

                        {dependency.ml_assessment && (
                          <div className="ml-summary-row">
                            <p>
                              <strong>ML Risk Probability:</strong>{' '}
                              {dependency.ml_assessment.risk_probability}% (
                              {dependency.ml_assessment.prediction === 'high_risk'
                                ? 'High Risk'
                                : 'Low Risk'}
                              )
                            </p>

                            {dependency.ml_assessment.top_factors?.length > 0 && (
                              <details className="ml-shap-details">
                                <summary>AI Risk Factors (SHAP)</summary>
                                <div className="ml-shap-list">
                                  {dependency.ml_assessment.top_factors.map(
                                    (factor, index) => (
                                      <div className="ml-shap-item" key={index}>
                                        <span>
                                          <strong>{factor.feature}</strong> (
                                          {factor.value})
                                        </span>
                                        <span
                                          className={`ml-shap-impact ${
                                            factor.direction === 'increases_risk'
                                              ? 'increases'
                                              : 'reduces'
                                          }`}
                                        >
                                          {factor.direction === 'increases_risk'
                                            ? 'Increases risk'
                                            : 'Reduces risk'}{' '}
                                          (
                                          {factor.impact > 0
                                            ? `+${factor.impact}`
                                            : factor.impact}
                                          )
                                        </span>
                                      </div>
                                    )
                                  )}
                                </div>
                              </details>
                            )}
                          </div>
                        )}

                        {dependency.explanation?.length > 0 && (
                          <details className="explanation">
                            <summary>Why this score?</summary>

                            <ul>
                              {dependency.explanation.map((reason, index) => (
                                <li key={index}>{reason}</li>
                              ))}
                            </ul>
                          </details>
                        )}

                        {dependency.remediation?.length > 0 && (
                          <details className="remediation">
                            <summary>Remediation</summary>

                            <div className="remediation-list">
                              {dependency.remediation.map((item, index) => (
                                <div className="remediation-item" key={index}>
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
                          {dependency.total_vulnerabilities ?? 0}
                        </p>

                        {dependency.vulnerabilities?.length > 0 && (
                          <div className="vulnerabilities">
                            <h4>Vulnerability Details</h4>

                            {dependency.vulnerabilities.map((vulnerability, index) => (
                              <div className="vulnerability" key={index}>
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
                    )}
                  </div>
                ))
              )}
            </div>
          )}
        </div>
      )}

      <PackageScanner />
    </div>
  )
}

export default App