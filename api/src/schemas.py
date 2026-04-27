import re
from enum import Enum
from uuid import UUID
from datetime import datetime
from typing import List, Optional
from pydantic import BaseModel, Field, validator


class AssetType(str, Enum):
    DOMAIN = "domain"
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    CIDR = "cidr"


class ScanType(str, Enum):
    QUICK = "quick"
    STANDARD = "standard"
    FULL = "full"
    CUSTOM = "custom"


class ToolName(str, Enum):
    NMAP = "nmap"
    DIRSEARCH = "dirsearch"
    WHATWEB = "whatweb"
    NIKTO = "nikto"
    NUCLEI = "nuclei"
    OPENVAS = "openvas"
    WAYBACK = "wayback"
    SUBFINDER = "subfinder"
    JSSCAN = "jsscan"


class ScanStatus(str, Enum):
    """
    Scan lifecycle status values.

    Lifecycle:
        queued → running → (terminal state)

    Terminal States:
        - completed: All jobs completed successfully
        - completed_with_errors: Some jobs completed, some failed
        - completed_with_timeouts: At least one job timed out
        - failed: All jobs failed
        - cancelled: Scan was manually cancelled
    """
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    COMPLETED_WITH_ERRORS = "completed_with_errors"
    COMPLETED_WITH_TIMEOUTS = "completed_with_timeouts"
    FAILED = "failed"
    CANCELLED = "cancelled"


class JobStatus(str, Enum):
    QUEUED = "queued"
    ASSIGNED = "assigned"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    TIMEOUT = "timeout"
    CANCELLED = "cancelled"


SCAN_TYPE_TOOLS = {
    ScanType.QUICK: [ToolName.NMAP, ToolName.WHATWEB],
    ScanType.STANDARD: [
        ToolName.NMAP,
        ToolName.DIRSEARCH,
        ToolName.WHATWEB,
        ToolName.NIKTO,
        ToolName.SUBFINDER,
    ],
    ScanType.FULL: [
        ToolName.NMAP,
        ToolName.DIRSEARCH,
        ToolName.WHATWEB,
        ToolName.NIKTO,
        ToolName.NUCLEI,
        ToolName.OPENVAS,
        ToolName.WAYBACK,
        ToolName.SUBFINDER,
        ToolName.JSSCAN,
    ],
}


DOMAIN_REGEX = re.compile(
    r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,}$"
)
IPV4_REGEX = re.compile(
    r"^((25[0-5]|(2[0-4]|1\d|[1-9]|)\d)\.?\b){4}$"
)
IPV6_REGEX = re.compile(
    r"^([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}$|"
    r"^([0-9a-fA-F]{1,4}:){1,7}:$|"
    r"^::([0-9a-fA-F]{1,4}:){0,6}[0-9a-fA-F]{1,4}$"
)
CIDR_REGEX = re.compile(
    r"^((25[0-5]|(2[0-4]|1\d|[1-9]|)\d)\.?\b){4}/([0-9]|[1-2][0-9]|3[0-2])$"
)


class TargetInput(BaseModel):
    value: str = Field(..., min_length=1, max_length=253)

    @validator("value")
    def validate_target(cls, v: str) -> str:
        v = v.strip().lower()

        if not v:
            raise ValueError("Target cannot be empty")

        if DOMAIN_REGEX.match(v):
            return v
        if IPV4_REGEX.match(v):
            return v
        if IPV6_REGEX.match(v):
            return v
        if CIDR_REGEX.match(v):
            return v

        raise ValueError(
            f"Invalid target format: {v}. Must be domain, IPv4, IPv6, or CIDR"
        )


class ScanCreateRequest(BaseModel):
    targets: List[TargetInput] = Field(..., min_length=1, max_length=100)
    scan_type: ScanType = Field(default=ScanType.STANDARD)
    name: Optional[str] = Field(default=None, max_length=255)
    credential_ids: Optional[List[UUID]] = Field(default=None, max_length=10)
    tools: Optional[List[ToolName]] = Field(default=None)

    @validator("targets")
    def validate_unique_targets(cls, v: List[TargetInput]) -> List[TargetInput]:
        values = [t.value for t in v]
        if len(values) != len(set(values)):
            raise ValueError("Duplicate targets not allowed")
        return v

    @validator("credential_ids")
    def validate_unique_credentials(cls, v: Optional[List[UUID]]) -> Optional[List[UUID]]:
        if v is None:
            return v
        if len(v) != len(set(v)):
            raise ValueError("Duplicate credential IDs not allowed")
        return v

    @validator("tools", always=True)
    @classmethod
    def validate_tools_for_custom_scan(cls, v: Optional[List[ToolName]], values) -> Optional[List[ToolName]]:
        """Validate tools field for custom scans."""
        scan_type = values.get("scan_type")

        # Custom scans MUST have tools specified
        if scan_type == ScanType.CUSTOM:
            if not v:
                raise ValueError("tools field is required when scan_type is 'custom'")
            if len(v) == 0:
                raise ValueError("At least one tool must be specified for custom scans")
            if len(v) != len(set(v)):
                raise ValueError("Duplicate tools not allowed")
            return v

        # Non-custom scans: ignore tools field if provided (backwards compatible)
        return None


class JobResponse(BaseModel):
    job_id: UUID
    tool: ToolName
    target: str
    status: JobStatus
    queued_at: datetime


class ScanCreateResponse(BaseModel):
    scan_id: UUID
    name: Optional[str]
    scan_type: ScanType
    status: ScanStatus
    targets: List[str]
    jobs: List[JobResponse]
    created_at: datetime


class ScanStatusResponse(BaseModel):
    scan_id: UUID
    name: Optional[str]
    scan_type: ScanType
    status: ScanStatus
    targets: List[str]
    total_jobs: int
    completed_jobs: int
    failed_jobs: int
    jobs: List[JobResponse]
    created_at: datetime
    started_at: Optional[datetime]
    completed_at: Optional[datetime]


class ErrorResponse(BaseModel):
    error: str
    detail: Optional[str] = None


class CredentialType(str, Enum):
    HTTP_BASIC = "http_basic"
    TOKEN = "token"
    SSH = "ssh"
    API_KEY = "api_key"


class CredentialCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=255)
    type: CredentialType
    username: Optional[str] = Field(default=None, max_length=255)
    secret: str = Field(..., min_length=1)
    scope: str = Field(..., min_length=1, max_length=255)

    @validator("scope")
    def validate_scope(cls, v: str) -> str:
        v = v.strip().lower()
        if not v:
            raise ValueError("Scope cannot be empty")
        if v == "*":
            return v
        if DOMAIN_REGEX.match(v):
            return v
        if IPV4_REGEX.match(v):
            return v
        if CIDR_REGEX.match(v):
            return v
        if v.startswith("*.") and DOMAIN_REGEX.match(v[2:]):
            return v
        raise ValueError(
            f"Invalid scope: {v}. Must be domain, IP, CIDR, wildcard (*), or *.domain"
        )


class CredentialResponse(BaseModel):
    credential_id: UUID
    name: str
    type: CredentialType
    username: Optional[str]
    scope: str
    created_at: datetime


class CredentialListResponse(BaseModel):
    credentials: List[CredentialResponse]
    total: int


class ScanProgressResponse(BaseModel):
    """Real-time progress information for a scan."""
    scan_id: UUID
    scan_status: str
    total_jobs: int
    jobs_by_status: dict  # e.g., {"queued": 2, "running": 1, "completed": 5}
    running_tools: List[str]  # Unique list of tools currently running
    completed_jobs: int
    progress_percent: int  # 0-100
