"""
routers/events.py — Security event listing, filtering, and detail endpoints.
"""
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query
import aiosqlite

from app.auth import get_current_user
from app.database import get_db
from app.models import SecurityEvent, EventListResponse

router = APIRouter(prefix="/api/events", tags=["events"])


@router.get("", response_model=EventListResponse)
async def list_events(
    severity: Optional[str] = Query(None, pattern="^(high|medium|low)$"),
    category: Optional[str] = Query(None, max_length=64),
    decision: Optional[str] = Query(None, pattern="^(ALLOW|FLAG|BLOCK)$"),
    date_from: Optional[str] = Query(None),
    date_to: Optional[str] = Query(None),
    search: Optional[str] = Query(None, max_length=128),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    db: aiosqlite.Connection = Depends(get_db),
    _: dict = Depends(get_current_user),
):
    """
    List security events with optional filtering and pagination.

    Filters:
      - severity   : high | medium | low
      - category   : SQL_INJECTION | XSS | PATH_TRAVERSAL | etc.
      - decision   : ALLOW | FLAG | BLOCK
      - date_from  : ISO8601 datetime string
      - date_to    : ISO8601 datetime string
      - search     : partial match on path or detection_reason
    """
    conditions = []
    params = []

    if severity:
        conditions.append("severity = ?")
        params.append(severity)
    if category:
        conditions.append("threat_category = ?")
        params.append(category)
    if decision:
        conditions.append("decision = ?")
        params.append(decision)
    if date_from:
        conditions.append("timestamp >= ?")
        params.append(date_from)
    if date_to:
        conditions.append("timestamp <= ?")
        params.append(date_to)
    if search:
        conditions.append("(path LIKE ? OR detection_reason LIKE ? OR threat_category LIKE ?)")
        like = f"%{search}%"
        params.extend([like, like, like])

    where_clause = "WHERE " + " AND ".join(conditions) if conditions else ""

    # Count total matching records
    count_sql = f"SELECT COUNT(*) as cnt FROM security_events {where_clause}"
    async with db.execute(count_sql, params) as cur:
        count_row = await cur.fetchone()
    total = count_row["cnt"] if count_row else 0

    # Fetch paginated results
    offset = (page - 1) * page_size
    data_sql = f"""
        SELECT id, event_id, timestamp, method, path, query_params,
               content_type, body_size, client_id, threat_category,
               risk_score, severity, detection_reason, decision,
               rule_triggered, ml_score, waf_mode
        FROM security_events
        {where_clause}
        ORDER BY timestamp DESC
        LIMIT ? OFFSET ?
    """
    async with db.execute(data_sql, params + [page_size, offset]) as cur:
        rows = await cur.fetchall()

    events = [SecurityEvent(**dict(row)) for row in rows]
    total_pages = max(1, (total + page_size - 1) // page_size)

    return EventListResponse(
        events=events,
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )


@router.get("/{event_id}", response_model=SecurityEvent)
async def get_event(
    event_id: str,
    db: aiosqlite.Connection = Depends(get_db),
    _: dict = Depends(get_current_user),
):
    """Return full details for a specific security event."""
    async with db.execute(
        """SELECT id, event_id, timestamp, method, path, query_params,
                  content_type, body_size, client_id, threat_category,
                  risk_score, severity, detection_reason, decision,
                  rule_triggered, ml_score, waf_mode
           FROM security_events WHERE event_id = ?""",
        (event_id,),
    ) as cur:
        row = await cur.fetchone()

    if row is None:
        raise HTTPException(status_code=404, detail="Event not found")
    return SecurityEvent(**dict(row))
