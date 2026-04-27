import React, { useState, useEffect, useRef, useCallback } from 'react'
import { createWebSocket, getChatHistory } from '../api/client'

const SEV = {
  critical: 'text-red-400 bg-red-400/10 border-red-400/30',
  high:     'text-orange-400 bg-orange-400/10 border-orange-400/30',
  medium:   'text-yellow-400 bg-yellow-400/10 border-yellow-400/30',
  low:      'text-sky-400 bg-sky-400/10 border-sky-400/30',
  info:     'text-gray-400 bg-gray-400/10 border-gray-400/30',
}

const QUICK_CMDS = [
  'scan example.com with nmap',
  'run full recon on example.com',
  'subdomain enum for example.com',
  'explain SQL injection',
  'what is SSRF?',
  'how to fix XSS?',
]

// ── Message components ────────────────────────────────────────────────────────

function ScanStartedCard({ data }) {
  return (
    <div className="my-2 border border-emerald-500/30 bg-emerald-500/5 rounded-lg p-3">
      <div className="text-emerald-400 text-xs font-bold mb-2 flex items-center gap-2">
        <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
        SCAN INITIATED
      </div>
      <div className="grid grid-cols-2 gap-x-4 text-xs">
        <div><span className="text-gray-500">Targets:</span> <span className="text-gray-200">{data.targets?.join(', ')}</span></div>
        <div><span className="text-gray-500">Tools:</span> <span className="text-gray-200">{data.tools?.join(', ')}</span></div>
        <div className="col-span-2 mt-1 text-gray-600 truncate">ID: {data.scan_id}</div>
      </div>
    </div>
  )
}

function ScanEventCard({ ev }) {
  if (ev.event === 'scan_complete') {
    return (
      <div className="my-2 border border-purple-500/30 bg-purple-500/5 rounded-lg p-3">
        <div className="text-purple-400 text-xs font-bold mb-2">SCAN COMPLETE</div>
        <div className="flex gap-5 text-sm">
          <div><span className="text-gray-500 text-xs">Total </span><span className="text-gray-200 font-bold">{ev.total_findings}</span></div>
          <div><span className="text-gray-500 text-xs">True+ </span><span className="text-emerald-400 font-bold">{ev.true_positives}</span></div>
          <div><span className="text-gray-500 text-xs">Critical </span><span className="text-red-400 font-bold">{ev.critical}</span></div>
          <div><span className="text-gray-500 text-xs">High </span><span className="text-orange-400 font-bold">{ev.high}</span></div>
        </div>
      </div>
    )
  }
  if (ev.event === 'scan_tool_done') {
    return (
      <div className="text-xs text-gray-600 my-0.5 pl-3 border-l border-gray-800 flex items-center gap-2">
        <span className="text-emerald-600">✓</span>
        <span>{ev.tool}</span>
        <span className="text-gray-700">on</span>
        <span>{ev.target}</span>
        <span className="text-gray-700">—</span>
        <span>{ev.count} findings</span>
      </div>
    )
  }
  if (ev.event === 'scan_tool_started') {
    return (
      <div className="text-xs text-gray-700 my-0.5 pl-3 border-l border-gray-800/50 flex items-center gap-2">
        <span className="w-1.5 h-1.5 rounded-full bg-blue-500/50 animate-pulse" />
        Running {ev.tool} on {ev.target}…
      </div>
    )
  }
  if (ev.event === 'scan_tool_error') {
    return (
      <div className="text-xs text-red-600 my-0.5 pl-3 border-l border-red-800">
        ✗ {ev.tool}: {ev.error}
      </div>
    )
  }
  return null
}

function Message({ msg }) {
  if (msg._type === 'scan_started') return <ScanStartedCard data={msg} />
  if (msg._type === 'scan_event')   return <ScanEventCard ev={msg.ev} />

  const isUser = msg.role === 'user'
  return (
    <div className={`flex ${isUser ? 'justify-end' : 'justify-start'} my-1.5`}>
      <div className={`max-w-[82%] rounded-lg px-4 py-2.5 text-sm ${
        isUser
          ? 'bg-emerald-500/15 border border-emerald-500/25 text-gray-100'
          : 'bg-gray-900 border border-gray-800 text-gray-200'
      }`}>
        {!isUser && (
          <div className="text-emerald-500 text-[10px] font-bold uppercase tracking-wider mb-1">
            AI Copilot
          </div>
        )}
        <div className="whitespace-pre-wrap leading-relaxed">{msg.content}</div>
      </div>
    </div>
  )
}

// ── Main ChatBox ──────────────────────────────────────────────────────────────

export default function ChatBox({ onWsEvent }) {
  const [messages, setMessages] = useState([
    {
      role: 'assistant',
      content: 'AI Security Copilot ready.\n\nAsk any cybersecurity question, or trigger a scan:\n  • "scan example.com with nmap"\n  • "run full recon on target.com"\n  • "scan multiple domains: a.com, b.com"\n  • "what is SQL injection?"',
    },
  ])
  const [input,     setInput]     = useState('')
  const [streaming, setStreaming] = useState('')
  const [thinking,  setThinking]  = useState(false)
  const [connected, setConnected] = useState(false)
  const wsRef    = useRef(null)
  const bottomRef = useRef(null)

  // Load persisted chat history on mount
  useEffect(() => {
    getChatHistory()
      .then(({ data }) => {
        if (Array.isArray(data) && data.length > 0) {
          setMessages(data.map(m => ({ role: m.role, content: m.content })))
        }
      })
      .catch(() => {})
  }, [])

  const connect = useCallback(() => {
    if (wsRef.current?.readyState === WebSocket.OPEN) return

    const sock = createWebSocket()

    sock.onopen  = () => setConnected(true)
    sock.onclose = () => {
      setConnected(false)
      setTimeout(connect, 3000)
    }
    sock.onmessage = (e) => {
      const data = JSON.parse(e.data)

      if (data.type === 'thinking') {
        setThinking(true)
      } else if (data.type === 'chunk') {
        setThinking(false)
        setStreaming(p => p + data.content)
      } else if (data.type === 'done') {
        setThinking(false)
        if (data.content) {
          setMessages(p => [...p, { role: 'assistant', content: data.content }])
        }
        setStreaming('')
      } else if (data.type === 'scan_started') {
        setMessages(p => [...p, { ...data, _type: 'scan_started' }])
      } else if (data.event) {
        setMessages(p => [...p, { _type: 'scan_event', ev: data }])
        onWsEvent?.(data)
      }
    }

    wsRef.current = sock
  }, [onWsEvent])

  useEffect(() => {
    connect()
    return () => wsRef.current?.close()
  }, [connect])

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: 'smooth' })
  }, [messages, streaming, thinking])

  const send = () => {
    const msg = input.trim()
    if (!msg || !connected) return
    setMessages(p => [...p, { role: 'user', content: msg }])
    wsRef.current.send(JSON.stringify({ message: msg }))
    setInput('')
  }

  return (
    <div className="h-full flex flex-col">

      {/* Messages */}
      <div className="flex-1 overflow-y-auto px-5 py-4">
        {messages.map((m, i) => <Message key={i} msg={m} />)}

        {thinking && (
          <div className="flex justify-start my-1.5">
            <div className="bg-gray-900 border border-gray-800 rounded-lg px-4 py-2.5 flex gap-1.5 items-center">
              {[0, 1, 2].map(i => (
                <span
                  key={i}
                  className="w-1.5 h-1.5 bg-emerald-400 rounded-full animate-bounce"
                  style={{ animationDelay: `${i * 0.15}s` }}
                />
              ))}
            </div>
          </div>
        )}

        {streaming && (
          <div className="flex justify-start my-1.5">
            <div className="max-w-[82%] bg-gray-900 border border-gray-800 rounded-lg px-4 py-2.5">
              <div className="text-emerald-500 text-[10px] font-bold uppercase tracking-wider mb-1">AI Copilot</div>
              <div className="text-sm whitespace-pre-wrap leading-relaxed text-gray-200">
                {streaming}<span className="animate-pulse text-emerald-400">▌</span>
              </div>
            </div>
          </div>
        )}

        <div ref={bottomRef} />
      </div>

      {/* Quick commands */}
      <div className="px-5 py-2 flex gap-2 flex-wrap border-t border-gray-800/60">
        {QUICK_CMDS.map(cmd => (
          <button
            key={cmd}
            onClick={() => setInput(cmd)}
            className="text-[11px] px-2 py-1 rounded bg-gray-900 border border-gray-800 text-gray-500 hover:text-gray-300 hover:border-gray-600 transition-all"
          >
            {cmd}
          </button>
        ))}
      </div>

      {/* Input bar */}
      <div className="px-5 py-3 border-t border-gray-800">
        <div className="flex gap-2 items-center">
          <span
            title={connected ? 'Connected' : 'Reconnecting…'}
            className={`w-2 h-2 shrink-0 rounded-full ${connected ? 'bg-emerald-400' : 'bg-red-500 animate-pulse'}`}
          />
          <input
            value={input}
            onChange={e => setInput(e.target.value)}
            onKeyDown={e => e.key === 'Enter' && !e.shiftKey && send()}
            placeholder="Ask a security question or type a scan command…"
            className="flex-1 bg-gray-900 border border-gray-700 rounded-lg px-4 py-2.5 text-sm text-gray-100 placeholder-gray-600 focus:outline-none focus:border-emerald-600/50 transition-colors"
          />
          <button
            onClick={send}
            disabled={!connected || !input.trim()}
            className="px-5 py-2.5 bg-emerald-700 hover:bg-emerald-600 disabled:bg-gray-800 disabled:text-gray-600 rounded-lg text-sm font-medium transition-colors"
          >
            Send
          </button>
        </div>
      </div>
    </div>
  )
}
