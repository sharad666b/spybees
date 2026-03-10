import React, { useState, useEffect } from 'react'
import { getScans, deleteScan, stopScan } from '../api/client'

const STATUS = {
  pending: { cls: 'text-yellow-400 bg-yellow-400/10', label: 'PENDING' },
  running: { cls: 'text-blue-400 bg-blue-400/10',    label: 'RUNNING' },
  done:    { cls: 'text-emerald-400 bg-emerald-400/10', label: 'DONE' },
  stopped: { cls: 'text-gray-400 bg-gray-400/10',     label: 'STOPPED' },
  error:   { cls: 'text-red-400 bg-red-400/10',       label: 'ERROR' },
}

function ScanRow({ scan, onDelete, onStop }) {
  const s = STATUS[scan.status] || STATUS.error
  const hasResults = scan.status === 'done'

  return (
    <div className="border border-gray-800 rounded-lg bg-gray-900/50 p-4 hover:border-gray-700 transition-colors">
      <div className="flex items-start justify-between gap-4">
        <div className="flex-1 min-w-0">
          <div className="flex items-center gap-2 mb-1.5">
            <span className={`text-[11px] px-2 py-0.5 rounded font-bold ${s.cls}`}>
              {s.label}
            </span>
            <span className="text-xs text-gray-600">{scan.tool}</span>
            {scan.status === 'running' && (
              <span className="w-3 h-3 border-2 border-blue-400/60 border-t-blue-400 rounded-full animate-spin ml-1" />
            )}
          </div>

          <div className="text-sm text-gray-200 font-medium truncate">
            {scan.targets?.join(', ')}
          </div>

          <div className="text-xs text-gray-700 mt-1">
            {new Date(scan.created_at).toLocaleString()}
            {scan.completed_at && (
              <span className="ml-2 text-gray-800">
                → {new Date(scan.completed_at).toLocaleString()}
              </span>
            )}
          </div>
        </div>

        <div className="flex items-center gap-5 text-right shrink-0">
          {hasResults && (
            <>
              <div>
                <div className="text-xl font-bold text-emerald-400">{scan.true_positives_count}</div>
                <div className="text-[10px] text-gray-600">True+</div>
              </div>
              <div>
                <div className="text-xl font-bold text-gray-500">{scan.findings_count}</div>
                <div className="text-[10px] text-gray-600">Total</div>
              </div>
            </>
          )}
          {scan.status === 'running' && (
            <button
              onClick={() => onStop(scan.id)}
              className="text-gray-600 hover:text-orange-400 transition-colors text-xs px-2 py-1 rounded border border-gray-800 hover:border-orange-400/40"
              title="Stop scan"
            >
              ■ Stop
            </button>
          )}
          <button
            onClick={() => onDelete(scan.id)}
            className="text-gray-700 hover:text-red-400 transition-colors text-xs p-1"
            title="Delete"
          >
            ✕
          </button>
        </div>
      </div>
    </div>
  )
}

export default function ScanStatus({ updates }) {
  const [scans,   setScans]   = useState([])
  const [loading, setLoading] = useState(true)

  const fetchScans = async () => {
    try {
      const { data } = await getScans()
      setScans(data)
    } catch (e) {
      console.error(e)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => { fetchScans() }, [])
  useEffect(() => {
    if (updates.length > 0) fetchScans()
  }, [updates])

  const handleStop = async (id) => {
    try {
      await stopScan(id)
      setScans(p => p.map(s => s.id === id ? { ...s, status: 'stopped' } : s))
    } catch (e) {
      console.error(e)
    }
  }

  const handleDelete = async (id) => {
    try {
      await deleteScan(id)
      setScans(p => p.filter(s => s.id !== id))
    } catch (e) {
      console.error(e)
    }
  }

  const running = scans.filter(s => s.status === 'running').length
  const done    = scans.filter(s => s.status === 'done').length

  return (
    <div className="h-full overflow-y-auto p-5">
      <div className="flex items-center gap-4 mb-5">
        <h2 className="text-sm font-bold text-gray-200 uppercase tracking-wider">Scan Jobs</h2>
        <div className="flex gap-3 text-xs text-gray-600">
          {running > 0 && <span className="text-blue-400">{running} running</span>}
          {done    > 0 && <span className="text-emerald-600">{done} completed</span>}
        </div>
        <button
          onClick={fetchScans}
          className="ml-auto text-xs px-3 py-1.5 rounded bg-gray-900 border border-gray-800 text-gray-500 hover:text-gray-300 transition-colors"
        >
          Refresh
        </button>
      </div>

      {loading ? (
        <div className="text-center text-gray-600 py-12 text-sm">Loading…</div>
      ) : scans.length === 0 ? (
        <div className="border border-gray-800 rounded-lg p-12 text-center">
          <div className="text-3xl mb-3">⚡</div>
          <div className="text-gray-500 text-sm">No scans yet</div>
          <div className="text-gray-700 text-xs mt-1">Use the Chat to trigger scans</div>
        </div>
      ) : (
        <div className="space-y-2">
          {scans.map(scan => (
            <ScanRow key={scan.id} scan={scan} onDelete={handleDelete} onStop={handleStop} />
          ))}
        </div>
      )}
    </div>
  )
}
