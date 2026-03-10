#!/usr/bin/env bash
set -e

ROOT="$(cd "$(dirname "$0")" && pwd)"
BACKEND="$ROOT/backend"
FRONTEND="$ROOT/frontend"

echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  AI Security Copilot — Setup"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

# ── Backend ──────────────────────────────────────────
echo ""
echo "[1/3] Installing Python dependencies…"
cd "$BACKEND"
python3 -m pip install -r requirements.txt --quiet

# ── Frontend ─────────────────────────────────────────
echo ""
echo "[2/3] Installing Node dependencies…"
cd "$FRONTEND"
if command -v npm &>/dev/null; then
    npm install --silent
else
    echo "⚠  npm not found — skipping frontend install"
fi

# ── Ollama model check ────────────────────────────────
echo ""
echo "[3/3] Checking Ollama…"
if command -v ollama &>/dev/null; then
    MODEL="${OLLAMA_MODEL:-llama3}"
    echo "  Pulling model: $MODEL (skipped if already present)"
    ollama pull "$MODEL" 2>/dev/null || echo "  ⚠  Could not pull $MODEL — ensure Ollama is running"
else
    echo "  ⚠  Ollama not found. Install from https://ollama.ai"
fi

echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  Setup complete!"
echo ""
echo "  Start backend:"
echo "    cd backend && python3 main.py"
echo ""
echo "  Start frontend (dev):"
echo "    cd frontend && npm run dev"
echo ""
echo "  Or build frontend and serve from backend:"
echo "    cd frontend && npm run build"
echo "    cd backend  && python3 main.py"
echo ""
echo "  Backend:  http://localhost:8080"
echo "  Frontend: http://localhost:5173  (dev mode)"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
