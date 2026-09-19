import { useState } from 'react'
import './App.css'

function App() {
  const [file, setFile] = useState(null)
  const [result, setResult] = useState(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [showDetails, setShowDetails] = useState(false)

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
        Upload your Node.js project configuration file to check
        its dependencies for known vulnerabilities.
      </p>

      <input
        type="file"
        accept=".json"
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
        </div>

          <div className="severity">
            <h3>Severity</h3>

            <p>Critical: {result.severity?.critical || 0}</p>
            <p>High: {result.severity?.high || 0}</p>
            <p>Moderate: {result.severity?.moderate || 0}</p>
            <p>Low: {result.severity?.low || 0}</p>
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