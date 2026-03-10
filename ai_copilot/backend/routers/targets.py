from fastapi import APIRouter, HTTPException, UploadFile, File
from pydantic import BaseModel

from utils.target_parser import parse_targets, parse_targets_from_bytes

router = APIRouter(prefix="/targets", tags=["targets"])


class TargetText(BaseModel):
    text: str


@router.post("/upload")
async def upload_targets(file: UploadFile = File(...)):
    """Accept .txt file upload → return parsed targets."""
    if file.content_type and file.content_type not in (
        "text/plain", "application/octet-stream", "text/csv"
    ):
        raise HTTPException(400, "Only plain text files are supported")

    data = await file.read()
    if len(data) > 5 * 1024 * 1024:  # 5 MB hard cap
        raise HTTPException(413, "File too large (max 5 MB)")

    targets = parse_targets_from_bytes(data)
    if not targets:
        raise HTTPException(422, "No valid targets found in file")

    return {"targets": targets, "count": len(targets)}


@router.post("/parse")
async def parse_target_text(body: TargetText):
    """Parse pasted text → return targets (also used by chat command)."""
    targets = parse_targets(body.text)
    if not targets:
        raise HTTPException(422, "No valid targets found")
    return {"targets": targets, "count": len(targets)}
