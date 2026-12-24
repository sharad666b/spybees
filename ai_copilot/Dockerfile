# ============================================================================
# Spybees AI Copilot — Multi-stage Dockerfile
# Stage 1: Build React frontend (Node 20)
# Stage 2: Python FastAPI backend serving the built React app
# ============================================================================

# ── Stage 1: React frontend build ────────────────────────────────────────────
FROM node:20-alpine AS frontend-builder

WORKDIR /build
COPY frontend/package.json frontend/package-lock.json* ./
RUN npm install --frozen-lockfile 2>/dev/null || npm install
COPY frontend/ .
RUN npm run build

# ── Stage 2: FastAPI backend ──────────────────────────────────────────────────
FROM python:3.11-slim-bookworm

LABEL maintainer="Sharad Bade"
LABEL description="Spybees AI Copilot — Ollama-powered security chatbot"

ENV PYTHONUNBUFFERED=1
ENV PYTHONDONTWRITEBYTECODE=1

RUN apt-get update && apt-get install -y --no-install-recommends     curl ca-certificates     && rm -rf /var/lib/apt/lists/*

# Directory layout mirrors the source tree so relative paths in main.py work:
#   /ai_copilot/backend/main.py  →  ../frontend/dist  →  /ai_copilot/frontend/dist
WORKDIR /ai_copilot

COPY backend/requirements.txt backend/
RUN pip install --no-cache-dir --upgrade pip &&     pip install --no-cache-dir -r backend/requirements.txt

COPY backend/ /ai_copilot/backend/

# React build output served by FastAPI
COPY --from=frontend-builder /build/dist /ai_copilot/frontend/dist

WORKDIR /ai_copilot/backend

HEALTHCHECK --interval=30s --timeout=10s --start-period=30s --retries=3     CMD curl -sf http://localhost:8080/api/health || exit 1

EXPOSE 8080
CMD ["python3", "main.py"]
