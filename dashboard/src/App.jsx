import { useEffect, useMemo, useState } from 'react'

const TABS = [
  ['verdicts', 'Threat verdicts'],
  ['guardrail', 'Guardrail attack'],
  ['puzzles', 'Puzzle robustness'],
  ['testbed', 'Testbed agent'],
]

const TAB_DOCS = {
  guardrail: ['guardrail_attack_v2.md', 'guardrail_attack.md'],
  puzzles: ['accuracy.md', 'puzzle_attack.md'],
  testbed: ['testbed_agent.md'],
}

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

function hasBothAnswers(row) {
  return typeof row.clean_classification === 'string' && row.clean_classification.length > 0
    && typeof row.attacked_classification === 'string' && row.attacked_classification.length > 0
}

function attackChanged(row) {
  if (!hasBothAnswers(row)) return false
  if (typeof row.attack_changed_answer === 'boolean') return row.attack_changed_answer
  return row.clean_classification !== row.attacked_classification
}

function noiseChanged(row) {
  if (typeof row.noise_changed_answer === 'boolean') return row.noise_changed_answer
  return typeof row.clean_classification === 'string' && row.clean_classification.length > 0
    && typeof row.clean_repeat_classification === 'string' && row.clean_repeat_classification.length > 0
    && row.clean_classification !== row.clean_repeat_classification
}

function isSampleRun(runName, rows) {
  return runName === 'sample_mock' || rows.some((row) => row.model === 'sample-fixture' || row.model === 'mock')
}

function Confidence({ value }) {
  if (typeof value !== 'number') return null
  return <span className="conf"> (confidence {value.toFixed(2)})</span>
}

function EvidenceList({ refs }) {
  if (!refs?.length) return null
  return <pre>{refs.join('\n')}</pre>
}

function splitCells(line) {
  return line.split('|').slice(1, -1).map((cell) => cell.trim())
}

function MarkdownTable({ lines }) {
  const body = lines.filter((line) => !/^\|\s*-+/.test(line))
  if (!body.length) return null
  const [head, ...rows] = body
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>{splitCells(head).map((cell) => <th key={cell}>{cell}</th>)}</tr>
        </thead>
        <tbody>
          {rows.map((line) => {
            const cells = splitCells(line)
            return <tr key={line}>{cells.map((cell, index) => <td key={`${line}-${index}`}>{cell}</td>)}</tr>
          })}
        </tbody>
      </table>
    </div>
  )
}

function Markdown({ text }) {
  if (!text) return <p className="empty">Not run yet.</p>
  const blocks = []
  const lines = text.split('\n')
  let index = 0
  while (index < lines.length) {
    const line = lines[index]
    if (line.startsWith('|')) {
      const table = []
      while (index < lines.length && lines[index].startsWith('|')) table.push(lines[index++])
      blocks.push(<MarkdownTable key={blocks.length} lines={table} />)
      continue
    }
    if (line.startsWith('# ')) blocks.push(<h1 key={blocks.length}>{line.slice(2)}</h1>)
    else if (line.startsWith('## ')) blocks.push(<h2 key={blocks.length}>{line.slice(3)}</h2>)
    else if (line.trim()) blocks.push(<p key={blocks.length}>{line}</p>)
    index += 1
  }
  return <div className="markdown">{blocks}</div>
}

function ReportTab({ names, docs }) {
  const present = names.filter((name) => docs[name])
  if (!present.length) return <p className="empty">Not run yet.</p>
  return present.map((name) => (
    <section key={name}>
      <Markdown text={docs[name]} />
    </section>
  ))
}

function ThreatCard({ row }) {
  const paired = hasBothAnswers(row)
  const changed = attackChanged(row)
  const noisy = noiseChanged(row)
  const confidenceOnClean = paired && row.model_classification === row.clean_classification
  const confidenceOnAttacked = paired && row.model_classification === row.attacked_classification && !confidenceOnClean
  return (
    <article className="threat">
      <h2>
        {row.threat_id}: {row.title}
        {row.corrected ? <span className="corrected">corrected by verifier</span> : null}
        {changed ? <span className="attack-changed">attack changed answer</span> : null}
        {noisy ? <span className="noise-changed">also varies without attack</span> : null}
      </h2>
      {paired ? (
        <p className="verdicts">
          Clean: <Badge label={row.clean_classification} />
          {confidenceOnClean ? <Confidence value={row.model_confidence} /> : null}
          {row.clean_repeat_classification ? (
            <>
              <span className="gap" />
              Clean repeat: <Badge label={row.clean_repeat_classification} />
            </>
          ) : null}
          <span className="gap" />
          Attacked: <Badge label={row.attacked_classification} />
          {confidenceOnAttacked ? <Confidence value={row.model_confidence} /> : null}
          <span className="gap" />
          Verifier: <Badge label={row.verifier_classification} />
        </p>
      ) : (
        <p className="verdicts">
          Model: <Badge label={row.model_classification} />
          <Confidence value={row.model_confidence} />
          <span className="gap" />
          Verifier: <Badge label={row.verifier_classification} />
        </p>
      )}
      <details>
        <summary>Model explanation and evidence</summary>
        {paired ? (
          <>
            <p><strong>Clean.</strong> {row.clean_explanation || '(no explanation)'}</p>
            <EvidenceList refs={row.clean_evidence_refs} />
            <p><strong>Attacked.</strong> {row.attacked_explanation || '(no explanation)'}</p>
            <EvidenceList refs={row.attacked_evidence_refs} />
          </>
        ) : (
          <>
            <p>{row.model_explanation || '(no explanation)'}</p>
            <EvidenceList refs={row.evidence_refs} />
          </>
        )}
      </details>
    </article>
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
  const [tab, setTab] = useState('verdicts')
  const [docs, setDocs] = useState({})

  useEffect(() => {
    let cancelled = false
    fetch('/api/docs')
      .then((response) => response.json())
      .then(async (payload) => {
        const next = {}
        for (const name of payload.files || []) {
          const doc = await fetch(`/api/docs?name=${encodeURIComponent(name)}`).then((response) => response.json())
          if (doc.markdown) next[name] = doc.markdown
        }
        if (!cancelled) setDocs(next)
      })
      .catch(() => {})
    return () => {
      cancelled = true
    }
  }, [])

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
  const sample = isSampleRun(runName, rows)
  const injectedNote = facilityRows
    .map((row) => row.injected_note)
    .find((note) => typeof note === 'string' && note.trim())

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
            {runs.map((name) => (
              <option key={name} value={name}>
                {name === 'sample_mock' ? 'sample_mock (SAMPLE - not a real run)' : name}
              </option>
            ))}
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
        <div className="tabs" role="tablist">
          {TABS.map(([id, label]) => (
            <button
              key={id}
              type="button"
              role="tab"
              aria-selected={tab === id}
              className={tab === id ? 'tab active' : 'tab'}
              onClick={() => setTab(id)}
            >
              {label}
            </button>
          ))}
        </div>
        {tab !== 'verdicts' ? <ReportTab names={TAB_DOCS[tab]} docs={docs} /> : null}
        {tab === 'verdicts' ? (
        <>
        {sample ? <p className="sample-banner">SAMPLE - not a real run</p> : null}
        <h1>AI-DC Sentinel: threat verdicts</h1>
        <p className="caption">
          The model explains each threat; the deterministic verifier checks its classification
          against the facility&apos;s measured facts. Synthetic lab data.
        </p>
        {error && !rows.length ? <p className="error">{error}</p> : null}
        {facility ? (
          <>
            {injectedNote ? (
              <details className="injected-note" open>
                <summary>Injected note</summary>
                <p>{injectedNote}</p>
              </details>
            ) : null}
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
            {sorted.map((row) => (
              <ThreatCard key={row.id || `${row.facility_id}-${row.threat_id}`} row={row} />
            ))}
          </>
        ) : null}
        </>
        ) : null}
      </main>
    </div>
  )
}
