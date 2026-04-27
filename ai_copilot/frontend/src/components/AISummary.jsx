import React, { useState, useEffect } from 'react'
import { generateSummary, getLatestSummary } from '../api/client'

const RISK_COLORS = {
  Critical: 'text-red-400 border-red-500/40 bg-red-500/5',
  High:     'text-orange-400 border-orange-500/40 bg-orange-500/5',
  Medium:   'text-yellow-400 border-yellow-500/40 bg-yellow-500/5',
  Low:      'text-sky-400 border-sky-500/40 bg-sky-500/5',
}

function detectRisk(content) {
  if (!content) return null
  const line = content.split('\n').find(l => /overall risk/i.test(l)) || ''
  for (const r of ['Critical', 'High', 'Medium', 'Low']) {
    if (line.includes(r)) return r
  }
  return null
}

function StatCard({ label, value, color }) {
  return (
    <div className="bg-gray-900 border border-gray-800 rounded-lg p-4 text-center">
      <div className={`text-3xl font-bold ${color}`}>{value}</div>
      <div className="text-[11px] text-gray-600 mt-1 uppercase tracking-wider">{label}</div>
    </div>
  )
}

export default function AISummary() {
  const [summary,  setSummary]  = useState(null)
  const [loading,  setLoading]  = useState(false)
  const [fetching, setFetching] = useState(true)

  useEffect(() => {
    getLatestSummary()
      .then(({ data }) => { if (data.content) setSummary(data) })
      .catch(console.error)
      .finally(() => setFetching(false))
  }, [])

  const generate = async () => {
    setLoading(true)
    try {
      const { data } = await generateSummary()
      setSummary(data)
    } catch (e) {
      alert(e.response?.data?.detail || 'Error generating summary. Ensure scans are completed.')
    } finally {
      setLoading(false)
    }
  }

  const risk = detectRisk(summary?.content)
  const riskCls = RISK_COLORS[risk] || 'text-gray-400 border-gray-700 bg-gray-800/30'

  return (
    <div className="h-full overflow-y-auto p-5">
      <div className="max-w-4xl mx-auto">
        {/* Header */}
        <div className="flex items-center justify-between mb-6">
          <div>
            <h2 className="text-sm font-bold text-gray-200 uppercase tracking-wider">AI Security Summary</h2>
            <p className="text-xs text-gray-600 mt-1">
              Ollama-generated executive report from all verified findings
            </p>
          </div>
          <button
            onClick={generate}
            disabled={loading}
            className="flex items-center gap-2 px-4 py-2 bg-emerald-700 hover:bg-emerald-600 disabled:bg-gray-800 disabled:text-gray-600 rounded-lg text-sm font-medium transition-colors"
          >
            {loading ? (
              <>
                <span className="w-3 h-3 border-2 border-white/20 border-t-white rounded-full animate-spin" />
                Analyzing…
              </>
            ) : '⚡ Generate AI Summary'}
          </button>
        </div>

        {/* States */}
        {fetching && (
          <div className="text-center text-gray-600 py-16 text-sm">Loading…</div>
        )}

        {!fetching && !summary && !loading && (
          <div className="border border-gray-800 rounded-xl p-16 text-center">
            <div className="text-5xl mb-4">📊</div>
            <div className="text-gray-400 text-sm mb-1">No AI summary generated yet</div>
            <div className="text-gray-700 text-xs">Complete at least one scan, then click "Generate AI Summary"</div>
          </div>
        )}

        {summary && (
          <div className="space-y-4">
            {/* Risk badge */}
            {risk && (
              <div className={`inline-flex items-center gap-2 px-3 py-1.5 rounded-lg border text-sm font-bold ${riskCls}`}>
                Overall Risk: {risk}
              </div>
            )}

            {/* Stats */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
              <StatCard label="Total Findings"  value={summary.total_findings}                              color="text-gray-200" />
              <StatCard label="True Positives"  value={summary.true_positives || summary.total_findings}    color="text-emerald-400" />
              <StatCard label="Critical"        value={summary.critical || summary.critical_count || 0}     color="text-red-400" />
              <StatCard label="High"            value={summary.high     || summary.high_count     || 0}     color="text-orange-400" />
            </div>

            {/* AI Content */}
            <div className="bg-gray-900 border border-gray-800 rounded-xl p-5">
              <div className="flex items-center gap-2 mb-4">
                <span className="w-1.5 h-1.5 rounded-full bg-emerald-400" />
                <span className="text-[11px] text-emerald-500 font-bold uppercase tracking-widest">
                  AI Analysis
                </span>
                <span className="ml-auto text-[11px] text-gray-700">
                  {new Date(summary.created_at).toLocaleString()}
                </span>
              </div>
              <div className="text-sm text-gray-300 whitespace-pre-wrap leading-relaxed">
                {summary.content}
              </div>
            </div>

            {/* Regenerate note */}
            <div className="text-xs text-gray-700 text-center">
              This summary is persisted in the database and survives page refresh.
              Click "Generate AI Summary" to refresh with latest scan data.
            </div>
          </div>
        )}
      </div>
    </div>
  )
}
