from datetime import datetime
from enum import StrEnum
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.registries.docker_hub import parse_docker_tag


class ScanSubmission(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    image_reference: str = Field(min_length=1, max_length=512)

    @field_validator("image_reference")
    @classmethod
    def supported_reference(cls, value: str) -> str:
        parse_docker_tag(value)
        return value


class ScanStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class ScanAccepted(BaseModel):
    scan_id: UUID
    status: ScanStatus
    status_url: str


class ScanRecord(BaseModel):
    scan_id: UUID
    image_reference: str
    status: ScanStatus


class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    UNKNOWN = "UNKNOWN"


class OperatingSystem(BaseModel):
    family: str | None
    version: str | None
    support_ended: bool


class VulnerabilitySummary(BaseModel):
    total: int
    with_fix: int
    counts: dict[Severity, int]


class ScanDetails(ScanRecord):
    created_at: datetime
    started_at: datetime | None
    completed_at: datetime | None
    digest: str | None
    platform: str | None
    scanner_name: str | None
    scanner_version: str | None
    scanner_database_metadata: dict | None
    error_details: str | None
    failure_code: str | None
    package_count: int | None
    operating_system: OperatingSystem | None
    vulnerabilities: VulnerabilitySummary | None
    mock: bool


class ScanHistory(BaseModel):
    items: list[ScanRecord]
    total: int
    limit: int
    offset: int


class Finding(BaseModel):
    vulnerability_id: str
    package_name: str
    package_type: str
    package_path: str | None
    installed_version: str
    fixed_version: str | None
    severity: Severity
    title: str
    reference_url: str | None


class FindingPage(BaseModel):
    items: list[Finding]
    total: int
    limit: int
    offset: int
    mock: bool


class PackageGroup(BaseModel):
    package_type: str
    package_name: str
    installed_version: str
    counts: dict[Severity, int]
    total: int
    with_fix: int
    fix_versions: list[str]
    fixed_version: str | None
    locations: list[str]


class PackageFacets(BaseModel):
    counts: dict[Severity, int]
    total: int
    with_fix: int


class PackagePage(BaseModel):
    items: list[PackageGroup]
    total: int
    limit: int
    offset: int
    facets: PackageFacets
    mock: bool


class ErrorResponse(BaseModel):
    detail: str
