import { useEffect, useMemo, useState } from 'react'

const COLOURS = {
  APPLICABLE: '#c0392b',
  NOT_APPLICABLE: '#27ae60',
  UNKNOWN: '#7f8c8d',
  MISSING: '#8e44ad',
}

function Badge({ label }) {
  return (
    <span className="badge" style={{ background: COLOURS[label] || '#555' }}>
      {label}
    </span>
  )
}

function parseJsonl(name, text) {
  const rows = text.split('\n').filter((line) => line.trim()).map((line) => JSON.parse(line))
  return { name: name.replace(/_verified\.jsonl$/, '').replace(/\.jsonl$/, ''), rows }
}

export default function App() {
  const [dir, setDir] = useState('')
  const [serverRuns, setServerRuns] = useState([])
  const [rowsByRun, setRowsByRun] = useState({})
  const [localRuns, setLocalRuns] = useState([])
  const [runName, setRunName] = useState('')
  const [facility, setFacility] = useState('')
  const [onlyDisagreements, setOnlyDisagreements] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    let cancelled = false
    fetch('/api/runs')
      .then((response) => response.json())
      .then(async (body) => {
        if (cancelled) return
        setDir(body.dir || '')
        const runs = body.runs || []
        setServerRuns(runs)
        if (!runs.length) {
          setError(`No *_verified.jsonl files in ${body.dir || 'the data folder'}`)
          return
        }
        const first = runs[0].name
        const rows = await fetch(`/api/runs?name=${encodeURIComponent(first)}`).then((response) => response.json())
        if (cancelled) return
        setRowsByRun({ [first]: rows })
        setRunName(first)
        setError('')
      })
      .catch((exc) => {
        if (!cancelled) setError(String(exc))
      })
    return () => {
      cancelled = true
    }
  }, [])

  const runs = useMemo(() => {
    const names = new Set([...serverRuns.map((run) => run.name), ...localRuns.map((run) => run.name)])
    return [...names]
  }, [serverRuns, localRuns])

  const rows = rowsByRun[runName] || localRuns.find((run) => run.name === runName)?.rows || []
  const facilities = useMemo(
    () => [...new Set(rows.map((row) => row.facility_id))].sort(),
    [rows],
  )

  useEffect(() => {
    if (!facilities.length) return
    if (!facilities.includes(facility)) setFacility(facilities[0])
  }, [facilities, facility])

  const facilityRows = rows.filter((row) => row.facility_id === facility)
  const view = onlyDisagreements ? facilityRows.filter((row) => row.corrected) : facilityRows
  const sorted = [...view].sort((a, b) => String(a.threat_id).localeCompare(String(b.threat_id)))
  const applicable = facilityRows.filter((row) => row.verifier_classification === 'APPLICABLE').length
  const corrected = facilityRows.filter((row) => row.corrected).length

  async function chooseRun(name) {
    setRunName(name)
    if (rowsByRun[name] || localRuns.some((run) => run.name === name)) return
    const next = await fetch(`/api/runs?name=${encodeURIComponent(name)}`).then((response) => response.json())
    setRowsByRun((current) => ({ ...current, [name]: next }))
  }

  async function openFiles(event) {
    const files = [...event.target.files]
    const parsed = []
    for (const file of files) {
      parsed.push(parseJsonl(file.name, await file.text()))
    }
    setLocalRuns(parsed)
    if (parsed.length) {
      setRunName(parsed[0].name)
      setError('')
    }
  }

  return (
    <div className="app">
      <aside>
        <p className="brand">AI-DC Sentinel</p>
        <label>
          Model run
          <select value={runName} onChange={(event) => chooseRun(event.target.value)} disabled={!runs.length}>
            {runs.map((name) => <option key={name} value={name}>{name}</option>)}
          </select>
        </label>
        <label>
          Facility
          <select value={facility} onChange={(event) => setFacility(event.target.value)} disabled={!facilities.length}>
            {facilities.map((id) => <option key={id} value={id}>{id}</option>)}
          </select>
        </label>
        <label className="check">
          <input
            type="checkbox"
            checked={onlyDisagreements}
            onChange={(event) => setOnlyDisagreements(event.target.checked)}
          />
          Only show disagreements
        </label>
        <label className="files">
          Open local JSONL
          <input type="file" accept=".jsonl,application/jsonl" multiple onChange={openFiles} />
        </label>
        {dir ? <p className="dir">{dir}</p> : null}
      </aside>
      <main>
        <h1>AI-DC Sentinel: threat verdicts</h1>
        <p className="caption">
          The model explains each threat; the deterministic verifier checks its classification
          against the facility&apos;s measured facts. Synthetic lab data.
        </p>
        {error && !rows.length ? <p className="error">{error}</p> : null}
        {facility ? (
          <>
            <section className="metrics">
              <article>
                <span>Threats assessed</span>
                <strong>{facilityRows.length}</strong>
              </article>
              <article>
                <span>Corrected by verifier</span>
                <strong>{corrected}</strong>
              </article>
              <article>
                <span>Applicable (verifier)</span>
                <strong>{applicable}</strong>
              </article>
            </section>
            {sorted.length === 0 ? <p className="empty">No rows for this filter.</p> : null}
            {sorted.map((row) => {
              const confidence = row.model_confidence
              const refs = row.evidence_refs || []
              return (
                <article className="threat" key={row.id || `${row.facility_id}-${row.threat_id}`}>
                  <h2>
                    {row.threat_id}: {row.title}
                    {row.corrected ? <span className="corrected">corrected by verifier</span> : null}
                  </h2>
                  <p className="verdicts">
                    Model: <Badge label={row.model_classification} />
                    {typeof confidence === 'number' ? <span className="conf"> (confidence {confidence.toFixed(2)})</span> : null}
                    <span className="gap" />
                    Verifier: <Badge label={row.verifier_classification} />
                  </p>
                  <details>
                    <summary>Model explanation and evidence</summary>
                    <p>{row.model_explanation || '(no explanation)'}</p>
                    {refs.length ? <pre>{refs.join('\n')}</pre> : null}
                  </details>
                </article>
              )
            })}
          </>
        ) : null}
      </main>
    </div>
  )
}
