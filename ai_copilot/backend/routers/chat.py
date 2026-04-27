import asyncio
import json
import uuid

from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from sqlalchemy import select

from database import AsyncSessionLocal
from models import ChatMessage, Scan
from ai.engine import ai_engine
from ai.command_router import parse_command
from tasks.worker import ws_manager, run_scan_job

router = APIRouter(prefix="/chat", tags=["chat"])


@router.websocket("/ws")
async def chat_ws(ws: WebSocket) -> None:
    await ws_manager.connect(ws)
    history: list[dict] = []

    # Pre-load last 20 messages for continuity
    async with AsyncSessionLocal() as db:
        rows = (
            await db.execute(
                select(ChatMessage).order_by(ChatMessage.created_at.desc()).limit(20)
            )
        ).scalars().all()
        history = [{"role": r.role, "content": r.content} for r in reversed(rows)]

    try:
        while True:
            raw = await ws.receive_text()
            payload = json.loads(raw)
            user_msg = payload.get("message", "").strip()
            if not user_msg:
                continue

            # Persist user message
            async with AsyncSessionLocal() as db:
                db.add(ChatMessage(role="user", content=user_msg))
                await db.commit()
            history.append({"role": "user", "content": user_msg})

            # ── Command detection (regex-first, fast) ────────────────────
            cmd = parse_command(user_msg)

            # If regex found scan intent but no targets, ask LLM to extract
            if cmd.is_scan and cmd.needs_llm_targets:
                llm_parsed = await ai_engine.parse_scan_command(user_msg)
                cmd.targets = llm_parsed.get("targets", [])
                if not cmd.tools:
                    cmd.tools = llm_parsed.get("tools", ["nmap"])

            if cmd.is_scan and cmd.targets:
                # ── Scan branch ──────────────────────────────────────────
                scan_id = str(uuid.uuid4())
                async with AsyncSessionLocal() as db:
                    db.add(Scan(
                        id=scan_id,
                        targets=cmd.targets,
                        tool=",".join(cmd.tools),
                        status="running",
                    ))
                    await db.commit()

                reply = (
                    f"Scan initiated `{scan_id}`\n"
                    f"Targets: {', '.join(cmd.targets)}\n"
                    f"Tools: {', '.join(cmd.tools)}\n"
                    f"Results will stream in real-time."
                )
                await ws_manager.send(ws, {
                    "type": "scan_started",
                    "scan_id": scan_id,
                    "targets": cmd.targets,
                    "tools": cmd.tools,
                    "message": reply,
                })

                async def _broadcast(data: dict) -> None:
                    await ws_manager.broadcast(data)

                asyncio.create_task(
                    run_scan_job(scan_id, cmd.targets, cmd.tools, AsyncSessionLocal, _broadcast)
                )

            else:
                # ── AI Q&A branch ────────────────────────────────────────
                await ws_manager.send(ws, {"type": "thinking"})
                parts: list[str] = []
                async for chunk in ai_engine.chat_stream(user_msg, history):
                    parts.append(chunk)
                    await ws_manager.send(ws, {"type": "chunk", "content": chunk})
                reply = "".join(parts)
                await ws_manager.send(ws, {"type": "done", "content": reply})

            # Persist AI reply
            async with AsyncSessionLocal() as db:
                db.add(ChatMessage(role="assistant", content=reply))
                await db.commit()
            history.append({"role": "assistant", "content": reply})

    except WebSocketDisconnect:
        ws_manager.disconnect(ws)


@router.get("/history")
async def chat_history(limit: int = 50):
    async with AsyncSessionLocal() as db:
        rows = (
            await db.execute(
                select(ChatMessage).order_by(ChatMessage.created_at.desc()).limit(limit)
            )
        ).scalars().all()
    return [
        {"role": r.role, "content": r.content, "created_at": r.created_at}
        for r in reversed(rows)
    ]
