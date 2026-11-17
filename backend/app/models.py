"""
models.py — Pydantic request/response models.

These define the shape of data coming in (requests) and going out (responses).
"""
from pydantic import BaseModel, Field, field_validator
from typing import Optional, List
from datetime import datetime


# ── Auth ──────────────────────────────────────────────────────────────────────

class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=1, max_length=128)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    username: str


# ── Security Events ───────────────────────────────────────────────────────────

class SecurityEvent(BaseModel):
    id: int
    event_id: str
    timestamp: str
    method: str
    path: str
    query_params: Optional[str]
    content_type: Optional[str]
    body_size: int
    client_id: Optional[str]
    threat_category: Optional[str]
    risk_score: int
    severity: str
    detection_reason: Optional[str]
    decision: str
    rule_triggered: Optional[str]
    ml_score: Optional[float]
    waf_mode: str


class EventListResponse(BaseModel):
    events: List[SecurityEvent]
    total: int
    page: int
    page_size: int
    total_pages: int


class EventFilterParams(BaseModel):
    severity: Optional[str] = None
    category: Optional[str] = None
    decision: Optional[str] = None
    date_from: Optional[str] = None
    date_to: Optional[str] = None
    search: Optional[str] = None
    page: int = Field(default=1, ge=1)
    page_size: int = Field(default=20, ge=1, le=100)


# ── Alerts ────────────────────────────────────────────────────────────────────

class Alert(BaseModel):
    id: int
    event_id: Optional[str]
    message: str
    severity: str
    acknowledged: bool
    created_at: str


# ── Dashboard ─────────────────────────────────────────────────────────────────

class DashboardStats(BaseModel):
    total_requests: int
    allowed: int
    blocked: int
    flagged: int
    high_severity: int
    medium_severity: int
    low_severity: int
    waf_mode: str
    ml_enabled: bool
    unacknowledged_alerts: int


class TrafficPoint(BaseModel):
    timestamp: str
    total: int
    blocked: int
    flagged: int


class CategoryCount(BaseModel):
    category: str
    count: int


class DashboardChartData(BaseModel):
    traffic_over_time: List[TrafficPoint]
    category_distribution: List[CategoryCount]


# ── Firewall Config ───────────────────────────────────────────────────────────

class FirewallConfig(BaseModel):
    waf_mode: str
    max_body_size: int
    rate_limit: int
    rate_window: int
    sqli_enabled: bool
    xss_enabled: bool
    path_traversal_enabled: bool
    cmdi_enabled: bool
    ml_enabled: bool
    ml_threshold: float


class FirewallConfigUpdate(BaseModel):
    waf_mode: Optional[str] = None
    max_body_size: Optional[int] = Field(default=None, ge=1024, le=10_485_760)
    rate_limit: Optional[int] = Field(default=None, ge=1, le=1000)
    rate_window: Optional[int] = Field(default=None, ge=10, le=300)
    sqli_enabled: Optional[bool] = None
    xss_enabled: Optional[bool] = None
    path_traversal_enabled: Optional[bool] = None
    cmdi_enabled: Optional[bool] = None
    ml_enabled: Optional[bool] = None
    ml_threshold: Optional[float] = Field(default=None, ge=0.0, le=1.0)

    @field_validator("waf_mode")
    @classmethod
    def validate_mode(cls, v):
        if v is not None and v not in ("monitor", "blocking"):
            raise ValueError("waf_mode must be 'monitor' or 'blocking'")
        return v


# ── Demo App Request (used for WAF test endpoint) ─────────────────────────────

class InspectRequest(BaseModel):
    method: str = "GET"
    path: str = "/"
    query_params: Optional[str] = None
    body: Optional[str] = None
    content_type: Optional[str] = None
    user_agent: Optional[str] = None
