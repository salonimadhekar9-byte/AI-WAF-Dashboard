"""
routers/alerts.py — Alert management endpoints.

Route order matters: /acknowledge-all must be declared BEFORE /{alert_id}
so FastAPI does not try to cast "acknowledge-all" as an integer.
"""
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query
import aiosqlite

from app.auth import get_current_user
from app.database import get_db

router = APIRouter(prefix="/api/alerts", tags=["alerts"])


@router.get("")
async def list_alerts(
    unacknowledged_only: bool = False,
    severity: Optional[str] = Query(None, pattern="^(high|medium|low)$"),
    limit: int = Query(100, ge=1, le=500),
    db: aiosqlite.Connection = Depends(get_db),
    _: dict = Depends(get_current_user),
):
    """
    List alerts with optional filters.

    - unacknowledged_only: return only alerts not yet acknowledged
    - severity            : filter by high | medium | low
    - limit               : max rows to return (default 100)
    """
    conditions = []
    params: list = []

    if unacknowledged_only:
        conditions.append("acknowledged = 0")
    if severity:
        conditions.append("severity = ?")
        params.append(severity)

    where = "WHERE " + " AND ".join(conditions) if conditions else ""
    sql = f"""
        SELECT id, event_id, message, severity, acknowledged, created_at
        FROM alerts
        {where}
        ORDER BY created_at DESC
        LIMIT ?
    """
    params.append(min(limit, 500))

    async with db.execute(sql, params) as cur:
        rows = await cur.fetchall()
    return [dict(row) for row in rows]


# ⚠ IMPORTANT: /acknowledge-all MUST be declared before /{alert_id}.
# If the parametric route comes first, FastAPI will attempt to cast the
# string "acknowledge-all" as an integer and return 422.

@router.patch("/acknowledge-all")
async def acknowledge_all_alerts(
    db: aiosqlite.Connection = Depends(get_db),
    _: dict = Depends(get_current_user),
):
    """Acknowledge all pending alerts in one operation."""
    await db.execute("UPDATE alerts SET acknowledged = 1 WHERE acknowledged = 0")
    await db.commit()
    return {"message": "All alerts acknowledged"}


@router.patch("/{alert_id}/acknowledge")
async def acknowledge_alert(
    alert_id: int,
    db: aiosqlite.Connection = Depends(get_db),
    _: dict = Depends(get_current_user),
):
    """Mark a single alert as acknowledged by its numeric ID."""
    async with db.execute(
        "SELECT id FROM alerts WHERE id = ?", (alert_id,)
    ) as cur:
        row = await cur.fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Alert not found")

    await db.execute(
        "UPDATE alerts SET acknowledged = 1 WHERE id = ?", (alert_id,)
    )
    await db.commit()
    return {"message": "Alert acknowledged"}
