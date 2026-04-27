import React, { useState, useEffect } from 'react'
import { getFindings } from '../api/client'

const SEV_CFG = {
  critical: { badge: 'text-red-400 bg-red-400/10 border border-red-400/30',    bar: 'bg-red-500' },
  high:     { badge: 'text-orange-400 bg-orange-400/10 border border-orange-400/30', bar: 'bg-orange-500' },
  medium:   { badge: 'text-yellow-400 bg-yellow-400/10 border border-yellow-400/30', bar: 'bg-yellow-500' },
  low:      { badge: 'text-sky-400 bg-sky-400/10 border border-sky-400/30',     bar: 'bg-sky-500' },
  info:     { badge: 'text-gray-400 bg-gray-400/10 border border-gray-400/30',  bar: 'bg-gray-600' },
}

const FILTERS = ['all', 'critical', 'high', 'medium', 'low', 'info']

function ConfBar({ value }) {
  const color = value >= 80 ? 'bg-emerald-500' : value >= 60 ? 'bg-yellow-500' : 'bg-gray-600'
  return (
    <div className="flex items-center gap-1.5">
      <div className="w-16 h-1 bg-gray-800 rounded overflow-hidden">
        <div className={`h-full rounded ${color}`} style={{ width: `${value}%` }} />
      </div>
      <span className={`text-[10px] font-bold ${value >= 80 ? 'text-emerald-400' : value >= 60 ? 'text-yellow-400' : 'text-gray-600'}`}>
        {value}%
      </span>
    </div>
  )
}

function FindingRow({ f, expanded, onToggle }) {
  const cfg = SEV_CFG[f.severity] || SEV_CFG.info
  return (
    <div
      className={`border rounded-lg overflow-hidden transition-colors cursor-pointer ${
        expanded ? 'border-gray-600' : 'border-gray-800 hover:border-gray-700'
      }`}
      onClick={onToggle}
    >
      <div className="flex items-center gap-3 p-3 bg-gray-900">
        <span className={`text-[11px] px-2 py-0.5 rounded font-bold shrink-0 ${cfg.badge}`}>
          {f.severity?.toUpperCase()}
        </span>
        <span className="text-sm text-gray-200 flex-1 truncate">{f.vulnerability}</span>
        <span className="text-xs text-gray-600 truncate max-w-[180px] hidden sm:block">{f.affected_asset}</span>
        <ConfBar value={f.confidence ?? 0} />
        <span className="text-gray-700 text-xs">{expanded ? '▲' : '▼'}</span>
      </div>

      {expanded && (
        <div className="p-4 bg-[#050a12] border-t border-gray-800 space-y-3">
          <div>
            <div className="text-[10px] text-gray-600 uppercase tracking-wider mb-1">Affected Asset</div>
            <div className="text-xs text-emerald-400 font-mono">{f.affected_asset}</div>
          </div>
          {f.proof && (
            <div>
              <div className="text-[10px] text-gray-600 uppercase tracking-wider mb-1">Proof / Evidence</div>
              <div className="text-xs text-gray-300 bg-gray-900 rounded p-2 font-mono whitespace-pre-wrap">{f.proof}</div>
            </div>
          )}
          {f.recommended_fix && (
            <div>
              <div className="text-[10px] text-gray-600 uppercase tracking-wider mb-1">Remediation</div>
              <div className="text-sm text-gray-300">{f.recommended_fix}</div>
            </div>
          )}
          {f.scan_id && (
            <div className="text-[10px] text-gray-700">Scan: {f.scan_id}</div>
          )}
        </div>
      )}
    </div>
  )
}

export default function VulnTable() {
  const [findings,  setFindings]  = useState([])
  const [stats,     setStats]     = useState({})
  const [filter,    setFilter]    = useState('all')
  const [loading,   setLoading]   = useState(true)
  const [expanded,  setExpanded]  = useState(null)

  const fetchFindings = async (sev) => {
    setLoading(true)
    try {
      const { data } = await getFindings(sev === 'all' ? null : sev)
      setFindings(data.findings)
      setStats(data.stats || {})
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => { fetchFindings(filter) }, [filter])

  return (
    <div className="h-full overflow-y-auto p-5">
      {/* Header + filters */}
      <div className="flex items-center gap-3 mb-4 flex-wrap">
        <h2 className="text-sm font-bold text-gray-200 uppercase tracking-wider">True Positive Findings</h2>

        <div className="flex gap-1 ml-auto flex-wrap">
          {FILTERS.map(f => {
            const cfg = SEV_CFG[f]
            const count = f === 'all' ? findings.length : stats[f] ?? 0
            return (
              <button
                key={f}
                onClick={() => { setFilter(f); setExpanded(null) }}
                className={`text-[11px] px-2.5 py-1 rounded border transition-all ${
                  filter === f
                    ? (cfg ? cfg.badge : 'text-emerald-400 bg-emerald-400/10 border-emerald-400/30')
                    : 'text-gray-600 border-gray-800 hover:text-gray-400'
                }`}
              >
                {f.toUpperCase()}
                {count > 0 && <span className="ml-1 opacity-60">{count}</span>}
              </button>
            )
          })}
        </div>
      </div>

      {/* Stats bar */}
      {Object.keys(stats).length > 0 && (
        <div className="flex gap-3 mb-4 flex-wrap">
          {['critical', 'high', 'medium', 'low'].map(s => (
            stats[s] > 0 && (
              <div key={s} className="flex items-center gap-1.5">
                <div className={`w-2 h-2 rounded-full ${SEV_CFG[s].bar}`} />
                <span className="text-xs text-gray-500">{s}: <span className="text-gray-300">{stats[s]}</span></span>
              </div>
            )
          ))}
        </div>
      )}

      {loading ? (
        <div className="text-center text-gray-600 py-12 text-sm">Loading…</div>
      ) : findings.length === 0 ? (
        <div className="border border-gray-800 rounded-lg p-12 text-center">
          <div className="text-3xl mb-3">🎯</div>
          <div className="text-gray-500 text-sm">No findings yet</div>
          <div className="text-gray-700 text-xs mt-1">Complete a scan to see true positives here</div>
        </div>
      ) : (
        <div className="space-y-2">
          {findings.map((f, i) => (
            <FindingRow
              key={i}
              f={f}
              expanded={expanded === i}
              onToggle={() => setExpanded(expanded === i ? null : i)}
            />
          ))}
        </div>
      )}
    </div>
  )
}
