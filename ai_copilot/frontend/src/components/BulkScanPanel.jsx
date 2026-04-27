import React, { useState, useEffect, useRef, useCallback } from 'react'
import {
  uploadTargetFile, parseTargetText,
  createBulkScan, getBulkJob,
  exportAllCsv, exportTargetCsv, exportBulkCsv,
} from '../api/client'

const ALL_TOOLS = ['nmap', 'nuclei', 'subfinder', 'amass', 'httpx', 'nikto']

const SEV = {
  critical: 'text-red-400',
  high:     'text-orange-400',
  medium:   'text-yellow-400',
  low:      'text-sky-400',
  info:     'text-gray-500',
}

// ── small helpers ─────────────────────────────────────────────────────────────

function ProgressBar({ percent, color = 'bg-emerald-500' }) {
  return (
    <div className="w-full h-1.5 bg-gray-800 rounded overflow-hidden">
      <div
        className={`h-full rounded transition-all duration-300 ${color}`}
        style={{ width: `${Math.min(100, percent)}%` }}
      />
    </div>
  )
}

function ToolChip({ name, active, onToggle }) {
  return (
    <button
      onClick={() => onToggle(name)}
      className={`text-xs px-2.5 py-1 rounded border transition-all ${
        active
          ? 'text-emerald-400 bg-emerald-400/10 border-emerald-500/40'
          : 'text-gray-600 border-gray-800 hover:text-gray-400 hover:border-gray-600'
      }`}
    >
      {name}
    </button>
  )
}

// ── main component ────────────────────────────────────────────────────────────

export default function BulkScanPanel({ wsEvents }) {
  const [inputTab,    setInputTab]    = useState('paste')   // 'paste' | 'file'
  const [rawText,     setRawText]     = useState('')
  const [targets,     setTargets]     = useState([])        // validated list
  const [tools,       setTools]       = useState(['nmap', 'httpx', 'nuclei'])
  const [parsing,     setParsing]     = useState(false)
  const [launching,   setLaunching]   = useState(false)
  const [error,       setError]       = useState('')
  const fileRef = useRef(null)

  // active bulk job state
  const [jobId,       setJobId]       = useState(null)
  const [job,         setJob]         = useState(null)       // BulkJob from API
  const [progress,    setProgress]    = useState({})         // { [target]: { percent, findings, tp, done } }
  const [completed,   setCompleted]   = useState(0)
  const [total,       setTotal]       = useState(0)

  // ── react to WebSocket bulk events ──────────────────────────────────────────
  useEffect(() => {
    if (!wsEvents?.length) return
    const ev = wsEvents[wsEvents.length - 1]

    if (ev.event === 'bulk_progress' && ev.bulk_job_id === jobId) {
      setCompleted(ev.completed)
      setTotal(ev.total)
      setProgress(p => ({
        ...p,
        [ev.target]: {
          done: true,
          findings: ev.findings,
          tp: ev.true_positives,
          scan_id: ev.scan_id,
          percent: 100,
        },
      }))
    }

    if (ev.event === 'bulk_target_started' && ev.bulk_job_id === jobId) {
      setProgress(p => ({
        ...p,
        [ev.target]: { done: false, percent: 30, findings: 0, tp: 0, scan_id: ev.scan_id },
      }))
    }

    if (ev.event === 'bulk_complete' && ev.bulk_job_id === jobId) {
      refreshJob()
    }
  }, [wsEvents, jobId])

  const refreshJob = useCallback(async () => {
    if (!jobId) return
    try {
      const { data } = await getBulkJob(jobId)
      setJob(data)
    } catch (_) {}
  }, [jobId])

  // poll while running
  useEffect(() => {
    if (!jobId || job?.status === 'done') return
    const t = setInterval(refreshJob, 4000)
    return () => clearInterval(t)
  }, [jobId, job?.status, refreshJob])

  // ── parse helpers ────────────────────────────────────────────────────────────

  const parseTargets = async () => {
    if (!rawText.trim()) return
    setParsing(true)
    setError('')
    try {
      const { data } = await parseTargetText(rawText)
      setTargets(data.targets)
    } catch (e) {
      setError(e.response?.data?.detail || 'Parse error')
    } finally {
      setParsing(false)
    }
  }

  const handleFile = async (e) => {
    const file = e.target.files?.[0]
    if (!file) return
    setParsing(true)
    setError('')
    try {
      const fd = new FormData()
      fd.append('file', file)
      const { data } = await uploadTargetFile(fd)
      setTargets(data.targets)
      setRawText(data.targets.join('\n'))
      setInputTab('paste')
    } catch (e) {
      setError(e.response?.data?.detail || 'File parse error')
    } finally {
      setParsing(false)
    }
  }

  // ── toggle tool ──────────────────────────────────────────────────────────────

  const toggleTool = (name) => {
    setTools(p => p.includes(name) ? p.filter(t => t !== name) : [...p, name])
  }

  // ── launch bulk scan ─────────────────────────────────────────────────────────

  const launch = async () => {
    if (!targets.length || !tools.length) return
    setLaunching(true)
    setError('')
    setProgress({})
    setCompleted(0)
    setJob(null)
    try {
      const { data } = await createBulkScan({ targets, tools })
      setJobId(data.bulk_job_id)
      setTotal(data.total_targets)
    } catch (e) {
      setError(e.response?.data?.detail || 'Launch error')
    } finally {
      setLaunching(false)
    }
  }

  // ── reset ────────────────────────────────────────────────────────────────────

  const reset = () => {
    setJobId(null); setJob(null); setProgress({})
    setTargets([]); setRawText(''); setError('')
    setCompleted(0); setTotal(0)
  }

  const overallPct = total ? Math.round(completed / total * 100) : 0
  const isDone     = job?.status === 'done'

  // ── render ───────────────────────────────────────────────────────────────────

  return (
    <div className="h-full overflow-y-auto p-5">
      <div className="max-w-5xl mx-auto space-y-4">

        {/* ── Title ── */}
        <div className="flex items-center justify-between">
          <div>
            <h2 className="text-sm font-bold text-gray-200 uppercase tracking-wider">Bulk Target Scanner</h2>
            <p className="text-xs text-gray-600 mt-0.5">Upload .txt file or paste targets — supports 1000+ domains/IPs</p>
          </div>
          {jobId && (
            <button onClick={reset} className="text-xs px-3 py-1.5 rounded bg-gray-900 border border-gray-800 text-gray-500 hover:text-gray-300 transition-colors">
              New Bulk Scan
            </button>
          )}
        </div>

        {!jobId && (
          <>
            {/* ── Input section ── */}
            <div className="bg-gray-900 border border-gray-800 rounded-xl p-4 space-y-3">
              {/* Tabs */}
              <div className="flex gap-1">
                {['paste', 'file'].map(t => (
                  <button key={t} onClick={() => setInputTab(t)}
                    className={`text-xs px-3 py-1.5 rounded transition-all capitalize ${
                      inputTab === t
                        ? 'bg-emerald-500/15 text-emerald-400 border border-emerald-500/30'
                        : 'text-gray-500 border border-gray-800 hover:text-gray-300'
                    }`}>
                    {t === 'paste' ? '📋 Paste Targets' : '📁 Upload .txt'}
                  </button>
                ))}
              </div>

              {inputTab === 'paste' ? (
                <div className="space-y-2">
                  <textarea
                    value={rawText}
                    onChange={e => setRawText(e.target.value)}
                    placeholder={"example.com\napi.example.com\n192.168.1.1\nhttps://test.example.com"}
                    rows={6}
                    className="w-full bg-gray-950 border border-gray-700 rounded-lg px-3 py-2.5 text-xs text-gray-300 font-mono placeholder-gray-700 focus:outline-none focus:border-emerald-600/50 resize-y"
                  />
                  <button onClick={parseTargets} disabled={parsing || !rawText.trim()}
                    className="text-xs px-4 py-2 bg-gray-800 border border-gray-700 hover:border-gray-500 text-gray-300 rounded-lg transition-colors disabled:opacity-40">
                    {parsing ? 'Parsing…' : 'Parse Targets'}
                  </button>
                </div>
              ) : (
                <div
                  onClick={() => fileRef.current?.click()}
                  className="border-2 border-dashed border-gray-700 rounded-xl p-10 text-center cursor-pointer hover:border-emerald-600/40 hover:bg-emerald-500/5 transition-all"
                >
                  <div className="text-3xl mb-2">📄</div>
                  <div className="text-sm text-gray-400">Click to upload .txt file</div>
                  <div className="text-xs text-gray-600 mt-1">One target per line — max 5 MB</div>
                  <input ref={fileRef} type="file" accept=".txt,text/plain" onChange={handleFile} className="hidden" />
                </div>
              )}
            </div>

            {/* ── Parsed targets preview ── */}
            {targets.length > 0 && (
              <div className="bg-gray-900 border border-gray-800 rounded-xl p-4">
                <div className="flex items-center justify-between mb-2">
                  <span className="text-xs text-emerald-400 font-bold uppercase tracking-wider">
                    {targets.length} Targets Parsed
                  </span>
                  <button onClick={() => setTargets([])} className="text-xs text-gray-600 hover:text-red-400">✕ Clear</button>
                </div>
                <div className="max-h-36 overflow-y-auto">
                  <div className="flex flex-wrap gap-1.5">
                    {targets.slice(0, 200).map(t => (
                      <span key={t} className="text-[11px] px-2 py-0.5 rounded bg-gray-800 border border-gray-700 text-gray-300 font-mono">
                        {t}
                      </span>
                    ))}
                    {targets.length > 200 && (
                      <span className="text-xs text-gray-600 px-2 py-0.5">+{targets.length - 200} more…</span>
                    )}
                  </div>
                </div>
              </div>
            )}

            {/* ── Tool selection ── */}
            <div className="bg-gray-900 border border-gray-800 rounded-xl p-4">
              <div className="text-xs text-gray-500 font-bold uppercase tracking-wider mb-2">Tools</div>
              <div className="flex gap-2 flex-wrap">
                {ALL_TOOLS.map(t => (
                  <ToolChip key={t} name={t} active={tools.includes(t)} onToggle={toggleTool} />
                ))}
              </div>
              <div className="text-xs text-gray-700 mt-2">
                {tools.length} tools × {targets.length} targets = {tools.length * targets.length} scan jobs
              </div>
            </div>

            {/* ── Error ── */}
            {error && (
              <div className="text-xs text-red-400 bg-red-400/10 border border-red-400/20 rounded-lg px-3 py-2">
                {error}
              </div>
            )}

            {/* ── Launch ── */}
            <button
              onClick={launch}
              disabled={!targets.length || !tools.length || launching}
              className="w-full py-2.5 bg-emerald-700 hover:bg-emerald-600 disabled:bg-gray-800 disabled:text-gray-600 rounded-xl text-sm font-bold transition-colors flex items-center justify-center gap-2"
            >
              {launching ? (
                <><span className="w-3.5 h-3.5 border-2 border-white/20 border-t-white rounded-full animate-spin" /> Starting…</>
              ) : `⚡ Launch Bulk Scan (${targets.length} targets)`}
            </button>
          </>
        )}

        {/* ── Progress section ── */}
        {jobId && (
          <div className="space-y-4">
            {/* Overall progress */}
            <div className="bg-gray-900 border border-gray-800 rounded-xl p-4">
              <div className="flex items-center justify-between mb-3">
                <div className="flex items-center gap-2">
                  {!isDone && <span className="w-2 h-2 rounded-full bg-blue-400 animate-pulse" />}
                  {isDone  && <span className="w-2 h-2 rounded-full bg-emerald-400" />}
                  <span className="text-xs font-bold text-gray-200 uppercase tracking-wider">
                    {isDone ? 'Scan Complete' : 'Scanning…'}
                  </span>
                </div>
                <span className="text-xs text-gray-500">{completed}/{total} targets  ·  {overallPct}%</span>
              </div>
              <ProgressBar percent={overallPct} color={isDone ? 'bg-emerald-500' : 'bg-blue-500'} />

              {/* Summary stats */}
              {isDone && job && (
                <div className="mt-4 grid grid-cols-4 gap-3">
                  {[
                    { label: 'Targets',      val: job.total_targets,  color: 'text-gray-200' },
                    { label: 'Completed',    val: job.completed_targets, color: 'text-emerald-400' },
                    { label: 'Scan IDs',     val: (job.scan_ids||[]).length, color: 'text-sky-400' },
                    { label: 'Tools Used',   val: (job.tools||[]).join(', '), color: 'text-purple-400' },
                  ].map(({ label, val, color }) => (
                    <div key={label} className="bg-gray-950 rounded-lg p-3 text-center">
                      <div className={`font-bold text-lg ${color}`}>{val}</div>
                      <div className="text-[10px] text-gray-600 mt-0.5 uppercase tracking-wider">{label}</div>
                    </div>
                  ))}
                </div>
              )}

              {/* Export buttons */}
              {isDone && (
                <div className="mt-3 flex gap-2 flex-wrap">
                  <a href={exportAllCsv()} download
                    className="text-xs px-3 py-1.5 rounded bg-emerald-700/20 border border-emerald-600/30 text-emerald-400 hover:bg-emerald-700/40 transition-colors flex items-center gap-1.5">
                    ⬇ Export All CSV
                  </a>
                  <a href={exportBulkCsv(jobId)} download
                    className="text-xs px-3 py-1.5 rounded bg-purple-700/20 border border-purple-600/30 text-purple-400 hover:bg-purple-700/40 transition-colors flex items-center gap-1.5">
                    ⬇ Export Bulk Job CSV
                  </a>
                </div>
              )}
            </div>

            {/* Per-target progress table */}
            <div className="bg-gray-900 border border-gray-800 rounded-xl overflow-hidden">
              <div className="px-4 py-2.5 border-b border-gray-800 flex items-center justify-between">
                <span className="text-xs font-bold text-gray-400 uppercase tracking-wider">Target Status</span>
                <span className="text-xs text-gray-600">{Object.keys(progress).length} / {total}</span>
              </div>
              <div className="max-h-96 overflow-y-auto divide-y divide-gray-800/50">
                {/* Running / completed targets */}
                {Object.entries(progress).map(([target, s]) => (
                  <div key={target} className="flex items-center gap-3 px-4 py-2.5 hover:bg-gray-800/30">
                    <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${s.done ? 'bg-emerald-400' : 'bg-blue-400 animate-pulse'}`} />
                    <span className="text-xs text-gray-300 font-mono flex-1 truncate">{target}</span>

                    {s.done && (
                      <>
                        <span className="text-[11px] text-gray-500">{s.findings} findings</span>
                        <span className="text-[11px] text-emerald-600">{s.tp} TP</span>
                        <a
                          href={exportTargetCsv(target)}
                          download
                          className="text-[10px] px-2 py-0.5 rounded bg-gray-800 border border-gray-700 text-gray-400 hover:text-emerald-400 hover:border-emerald-600/40 transition-colors"
                          title="Export CSV for this target"
                        >
                          CSV
                        </a>
                      </>
                    )}
                    {!s.done && (
                      <span className="text-[11px] text-blue-500 animate-pulse">scanning…</span>
                    )}
                  </div>
                ))}

                {/* Pending targets (not started yet) */}
                {job?.targets
                  ?.filter(t => !progress[t])
                  .slice(0, 50)
                  .map(t => (
                    <div key={t} className="flex items-center gap-3 px-4 py-2 opacity-40">
                      <span className="w-1.5 h-1.5 rounded-full shrink-0 bg-gray-600" />
                      <span className="text-xs text-gray-500 font-mono truncate">{t}</span>
                      <span className="text-[11px] text-gray-700 ml-auto">queued</span>
                    </div>
                  ))}

                {job?.targets?.filter(t => !progress[t]).length > 50 && (
                  <div className="px-4 py-2 text-xs text-gray-700">
                    +{job.targets.filter(t => !progress[t]).length - 50} more queued…
                  </div>
                )}
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  )
}
