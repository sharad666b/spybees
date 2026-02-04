import os
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional
from pathlib import Path

import httpx
from fastapi import APIRouter, Request, Form
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from redis import Redis

router = APIRouter(tags=["dashboard"])

# API base URL for internal calls
API_BASE_URL = os.environ.get("API_BASE_URL", "http://localhost:8000")

templates_dir = Path(__file__).parent.parent / "templates"
templates = Jinja2Templates(directory=str(templates_dir))

REDIS_URL = os.environ.get("REDIS_URL", "redis://localhost:6379/0")
WORKER_HEALTH_URL = os.environ.get(
    "WORKER_HEALTH_URL",
    "http://worker:8001/health"
)

MONITORED_QUEUES = [
    "jobs:nmap",
    "jobs:nuclei",
    "jobs:dirsearch",
    "jobs:whatweb",
    "jobs:nikto",
    "jobs:wayback",
    "jobs:subfinder",
    "jobs:jsscan",
]


def get_redis_client() -> Redis:
    return Redis.from_url(
        REDIS_URL,
        decode_responses=True,
        socket_connect_timeout=2,
        socket_timeout=2,
    )


def fetch_queue_status() -> Dict[str, Any]:
    try:
        redis = get_redis_client()
        redis.ping()

        queues = []
        total_pending = 0

        for queue_name in MONITORED_QUEUES:
            length = redis.llen(queue_name)
            queues.append({
                "name": queue_name,
                "length": length,
            })
            total_pending += length

        redis.close()

        return {
            "available": True,
            "queues": queues,
            "total_pending": total_pending,
            "error": None,
        }

    except Exception as e:
        return {
            "available": False,
            "queues": [],
            "total_pending": 0,
            "error": str(e)[:100],
        }


def fetch_worker_status() -> Dict[str, Any]:
    try:
        with httpx.Client(timeout=2.0) as client:
            response = client.get(WORKER_HEALTH_URL)

            if response.status_code == 200:
                data = response.json()
                return {
                    "available": True,
                    "worker_id": data.get("worker_id", "unknown"),
                    "jobs": data.get("jobs", {}),
                    "error": None,
                }
            else:
                return {
                    "available": False,
                    "worker_id": None,
                    "jobs": {},
                    "error": f"HTTP {response.status_code}",
                }

    except httpx.ConnectError:
        return {
            "available": False,
            "worker_id": None,
            "jobs": {},
            "error": "Connection refused",
        }

    except httpx.TimeoutException:
        return {
            "available": False,
            "worker_id": None,
            "jobs": {},
            "error": "Request timeout",
        }

    except Exception as e:
        return {
            "available": False,
            "worker_id": None,
            "jobs": {},
            "error": str(e)[:100],
        }


def fetch_scans_from_db() -> List[Dict[str, Any]]:
    try:
        from database import sync_engine
        from sqlalchemy import text
        from sqlalchemy.orm import Session

        with Session(sync_engine) as session:
            result = session.execute(text("""
                SELECT
                    s.scan_id,
                    s.name,
                    s.scan_type,
                    s.status,
                    s.targets,
                    s.created_at,
                    s.completed_at,
                    COUNT(j.job_id) as total_jobs,
                    SUM(CASE WHEN j.status = 'completed' THEN 1 ELSE 0 END) as completed_jobs,
                    SUM(CASE WHEN j.status IN ('failed', 'timeout') THEN 1 ELSE 0 END) as failed_jobs
                FROM scans s
                LEFT JOIN jobs j ON s.scan_id = j.scan_id
                GROUP BY s.scan_id
                ORDER BY s.created_at DESC
                LIMIT 50
            """))

            scans = []
            for row in result:
                scans.append({
                    "scan_id": str(row.scan_id),
                    "name": row.name,
                    "scan_type": row.scan_type,
                    "status": row.status,
                    "targets": row.targets or [],
                    "created_at": row.created_at.strftime("%Y-%m-%d %H:%M:%S") if row.created_at else "-",
                    "total_jobs": row.total_jobs or 0,
                    "completed_jobs": row.completed_jobs or 0,
                    "failed_jobs": row.failed_jobs or 0,
                })

            return scans

    except Exception:
        return []


def calculate_summary(scans: List[Dict[str, Any]]) -> Dict[str, int]:
    summary = {
        "total_scans": len(scans),
        "queued": 0,
        "running": 0,
        "completed": 0,
        "completed_with_errors": 0,
        "completed_with_timeouts": 0,
        "failed": 0,
        "cancelled": 0,
    }

    for scan in scans:
        status = scan.get("status", "").lower()
        if status in summary:
            summary[status] += 1

    return summary


@router.get("/dashboard", response_class=HTMLResponse)
async def dashboard(request: Request):
    scans = fetch_scans_from_db()
    queue_status = fetch_queue_status()
    worker_status = fetch_worker_status()
    summary = calculate_summary(scans)

    last_updated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    return templates.TemplateResponse(
        "dashboard.html",
        {
            "request": request,
            "scans": scans,
            "queue_status": queue_status,
            "worker_status": worker_status,
            "summary": summary,
            "last_updated": last_updated,
        },
    )


@router.get("/dashboard/scans/new", response_class=HTMLResponse)
async def show_create_scan_form(request: Request):
    """Display the Create Scan form."""
    return templates.TemplateResponse(
        "scan_create.html",
        {
            "request": request,
            "error": None,
            "form_data": {},
        },
    )


@router.post("/dashboard/scans", response_class=HTMLResponse)
async def create_scan_from_form(
    request: Request,
    scan_name: str = Form(...),
    scan_type: str = Form(...),
    target_type: str = Form(...),
    target_value: str = Form(...),
    tools: Optional[List[str]] = Form(None),
):
    """Handle scan creation form submission."""

    # Normalize tools parameter (HTML forms may send as list or string)
    normalized_tools = None
    if tools:
        # If tools is a list, keep it
        if isinstance(tools, list):
            normalized_tools = [t.strip() for t in tools if t.strip()]
        # If tools is a string, split by comma
        elif isinstance(tools, str):
            normalized_tools = [t.strip() for t in tools.split(',') if t.strip()]
        # Remove any empty strings
        if normalized_tools:
            normalized_tools = [t for t in normalized_tools if t]

    form_data = {
        "scan_name": scan_name,
        "scan_type": scan_type,
        "target_type": target_type,
        "target_value": target_value,
    }

    # Validate required fields
    if not scan_name.strip():
        return templates.TemplateResponse(
            "scan_create.html",
            {
                "request": request,
                "error": "Scan name is required",
                "form_data": form_data,
            },
        )

    if not target_value.strip():
        return templates.TemplateResponse(
            "scan_create.html",
            {
                "request": request,
                "error": "Target value is required",
                "form_data": form_data,
            },
        )

    # Validate scan_type
    valid_scan_types = ["quick", "standard", "full", "custom"]
    if scan_type not in valid_scan_types:
        return templates.TemplateResponse(
            "scan_create.html",
            {
                "request": request,
                "error": f"Invalid scan type. Must be one of: {', '.join(valid_scan_types)}",
                "form_data": form_data,
            },
        )

    # Validate target_type
    valid_target_types = ["domain", "ip", "url"]
    if target_type not in valid_target_types:
        return templates.TemplateResponse(
            "scan_create.html",
            {
                "request": request,
                "error": f"Invalid target type. Must be one of: {', '.join(valid_target_types)}",
                "form_data": form_data,
            },
        )

    # Build payload for API
    payload = {
        "name": scan_name.strip(),
        "scan_type": scan_type,
        "targets": [
            {
                "type": target_type,
                "value": target_value.strip(),
            }
        ],
    }

    # Add tools for custom scans only
    if scan_type == "custom":
        if normalized_tools and len(normalized_tools) > 0:
            payload["tools"] = normalized_tools
        else:
            # Should be caught by frontend validation, but handle gracefully
            return templates.TemplateResponse(
                "scan_create.html",
                {
                    "request": request,
                    "error": "At least one tool must be selected for custom scans",
                    "form_data": form_data,
                },
            )

    # Call the internal API
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            response = await client.post(
                f"{API_BASE_URL}/api/v1/scans",
                json=payload,
            )

            if response.status_code == 201:
                # Success - redirect to dashboard
                return RedirectResponse(
                    url="/dashboard",
                    status_code=303,
                )
            else:
                # API error
                try:
                    error_data = response.json()
                    error_msg = error_data.get("detail", f"API error: {response.status_code}")
                except Exception:
                    error_msg = f"API error: {response.status_code}"

                return templates.TemplateResponse(
                    "scan_create.html",
                    {
                        "request": request,
                        "error": error_msg,
                        "form_data": form_data,
                    },
                )

    except httpx.ConnectError:
        return templates.TemplateResponse(
            "scan_create.html",
            {
                "request": request,
                "error": "Failed to connect to API server",
                "form_data": form_data,
            },
        )

    except httpx.TimeoutException:
        return templates.TemplateResponse(
            "scan_create.html",
            {
                "request": request,
                "error": "API request timed out",
                "form_data": form_data,
            },
        )

    except Exception as e:
        return templates.TemplateResponse(
            "scan_create.html",
            {
                "request": request,
                "error": f"Unexpected error: {str(e)[:100]}",
                "form_data": form_data,
            },
        )


# ============================================================
# Scan Detail Page
# ============================================================

@router.get("/dashboard/scans/{scan_id}", response_class=HTMLResponse)
async def scan_detail(request: Request, scan_id: str):
    """Display detailed view of a single scan."""
    scan_data = None
    jobs_data = []
    findings_summary = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "info": 0,
        "total": 0,
    }
    error = None

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            # Fetch scan details
            scan_response = await client.get(
                f"{API_BASE_URL}/api/v1/scans/{scan_id}"
            )

            if scan_response.status_code == 404:
                return templates.TemplateResponse(
                    "scan_detail.html",
                    {
                        "request": request,
                        "scan": None,
                        "jobs": [],
                        "findings_summary": findings_summary,
                        "error": f"Scan {scan_id} not found",
                    },
                )

            if scan_response.status_code != 200:
                error = f"Failed to fetch scan: HTTP {scan_response.status_code}"
            else:
                scan_data = scan_response.json()

            # Fetch jobs list
            jobs_response = await client.get(
                f"{API_BASE_URL}/api/v1/scans/{scan_id}/jobs"
            )
            if jobs_response.status_code == 200:
                jobs_result = jobs_response.json()
                jobs_data = jobs_result.get("jobs", [])

            # Fetch findings summary
            findings_response = await client.get(
                f"{API_BASE_URL}/api/v1/scans/{scan_id}/findings/summary"
            )
            if findings_response.status_code == 200:
                findings_summary = findings_response.json()

    except httpx.ConnectError:
        error = "Failed to connect to API server"
    except httpx.TimeoutException:
        error = "API request timed out"
    except Exception as e:
        error = f"Error fetching scan details: {str(e)[:100]}"

    # Format timestamps for display
    if scan_data:
        for field in ["created_at", "started_at", "completed_at"]:
            if scan_data.get(field):
                try:
                    dt = datetime.fromisoformat(scan_data[field].replace("Z", "+00:00"))
                    scan_data[f"{field}_formatted"] = dt.strftime("%Y-%m-%d %H:%M:%S UTC")
                except Exception:
                    scan_data[f"{field}_formatted"] = scan_data[field]

    # Format job timestamps
    for job in jobs_data:
        for field in ["queued_at", "started_at", "completed_at"]:
            if job.get(field):
                try:
                    dt = datetime.fromisoformat(job[field].replace("Z", "+00:00"))
                    job[f"{field}_formatted"] = dt.strftime("%Y-%m-%d %H:%M:%S")
                except Exception:
                    job[f"{field}_formatted"] = job[field]
            else:
                job[f"{field}_formatted"] = "-"

    return templates.TemplateResponse(
        "scan_detail.html",
        {
            "request": request,
            "scan": scan_data,
            "jobs": jobs_data,
            "findings_summary": findings_summary,
            "error": error,
        },
    )


# ============================================================
# Scan Findings Page
# ============================================================

@router.get("/dashboard/scans/{scan_id}/findings", response_class=HTMLResponse)
async def scan_findings(request: Request, scan_id: str):
    """Display all findings for a scan."""
    scan_data = None
    findings_data = []
    summary = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "info": 0,
        "total": 0,
    }
    error = None

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            # Fetch scan details (for name and status)
            scan_response = await client.get(
                f"{API_BASE_URL}/api/v1/scans/{scan_id}"
            )

            if scan_response.status_code == 404:
                return templates.TemplateResponse(
                    "scan_findings.html",
                    {
                        "request": request,
                        "scan": None,
                        "findings": [],
                        "summary": summary,
                        "error": f"Scan {scan_id} not found",
                    },
                )

            if scan_response.status_code == 200:
                scan_data = scan_response.json()

            # Fetch all findings
            findings_response = await client.get(
                f"{API_BASE_URL}/api/v1/scans/{scan_id}/findings"
            )
            if findings_response.status_code == 200:
                findings_result = findings_response.json()
                findings_data = findings_result.get("findings", [])
                summary = findings_result.get("summary", summary)
                summary["total"] = findings_result.get("total", 0)

    except httpx.ConnectError:
        error = "Failed to connect to API server"
    except httpx.TimeoutException:
        error = "API request timed out"
    except Exception as e:
        error = f"Error fetching findings: {str(e)[:100]}"

    # Format timestamps for display
    for finding in findings_data:
        if finding.get("created_at"):
            try:
                dt = datetime.fromisoformat(finding["created_at"].replace("Z", "+00:00"))
                finding["created_at_formatted"] = dt.strftime("%Y-%m-%d %H:%M:%S")
            except Exception:
                finding["created_at_formatted"] = finding["created_at"]

    return templates.TemplateResponse(
        "scan_findings.html",
        {
            "request": request,
            "scan": scan_data,
            "findings": findings_data,
            "summary": summary,
            "error": error,
        },
    )
