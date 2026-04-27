import React, { useState, useEffect } from 'react'
import ChatBox       from './components/ChatBox'
import ScanStatus    from './components/ScanStatus'
import VulnTable     from './components/VulnTable'
import AISummary     from './components/AISummary'
import BulkScanPanel from './components/BulkScanPanel'
import { getHealth } from './api/client'

const TABS = [
  { id: 'chat',     label: '💬 Chat',       desc: 'AI Copilot' },
  { id: 'scans',    label: '⚡ Scans',      desc: 'Active Jobs' },
  { id: 'bulk',     label: '🗂 Bulk Scan',  desc: 'Multi-Target' },
  { id: 'findings', label: '🎯 Findings',   desc: 'True Positives' },
  { id: 'summary',  label: '📊 AI Summary', desc: 'Executive Report' },
]

export default function App() {
  const [tab, setTab]               = useState('chat')
  const [scanUpdates, setScanUpdates] = useState([])
  const [health, setHealth]         = useState(null)

  useEffect(() => {
    getHealth()
      .then(({ data }) => setHealth(data))
      .catch(() => setHealth({ status: 'error' }))
  }, [])

  const onWsEvent = (event) => {
    setScanUpdates(p => [...p.slice(-49), event])
  }

  return (
    <div className="h-screen flex flex-col bg-[#030712] text-gray-100 overflow-hidden">

      {/* ── Header ── */}
      <header className="flex items-center gap-4 px-5 py-2.5 border-b border-gray-800 shrink-0">
        <div className="flex items-center gap-2">
          <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
          <span className="text-emerald-400 font-bold text-sm tracking-widest uppercase">
            AI Security Copilot
          </span>
        </div>

        {health && (
          <div className="flex items-center gap-3 text-xs text-gray-600 ml-2">
            <span>Model: <span className="text-gray-400">{health.ollama_model}</span></span>
            {health.available_scanners?.length > 0 && (
              <span>Tools: <span className="text-emerald-600">{health.available_scanners.join(' · ')}</span></span>
            )}
          </div>
        )}

        <nav className="ml-auto flex gap-1">
          {TABS.map(t => (
            <button
              key={t.id}
              onClick={() => setTab(t.id)}
              className={`px-3 py-1.5 rounded text-xs transition-all ${
                tab === t.id
                  ? 'bg-emerald-500/15 text-emerald-400 border border-emerald-500/30'
                  : 'text-gray-500 hover:text-gray-300 border border-transparent'
              }`}
            >
              {t.label}
            </button>
          ))}
        </nav>
      </header>

      {/* ── Content ── */}
      <main className="flex-1 overflow-hidden">
        {tab === 'chat'     && <ChatBox       onWsEvent={onWsEvent} />}
        {tab === 'scans'    && <ScanStatus    updates={scanUpdates} />}
        {tab === 'bulk'     && <BulkScanPanel wsEvents={scanUpdates} />}
        {tab === 'findings' && <VulnTable />}
        {tab === 'summary'  && <AISummary />}
      </main>
    </div>
  )
}
