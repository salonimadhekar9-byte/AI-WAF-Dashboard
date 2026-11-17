"""
routers/dashboard.py — Dashboard statistics and chart data endpoints.
All values are read from the live SQLite database.
"""
from fastapi import APIRouter, Depends
import aiosqlite

from app.auth import get_current_user
from app.database import get_db
from app.models import DashboardStats, DashboardChartData, TrafficPoint, CategoryCount

router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])


@router.get("/stats", response_model=DashboardStats)
async def get_stats(
    db: aiosqlite.Connection = Depends(get_db),
    _: dict = Depends(get_current_user),
):
    """Return aggregate statistics for the dashboard summary cards."""

    # Total and decision counts
    async with db.execute(
        "SELECT COUNT(*) as total FROM security_events"
    ) as cur:
        total_row = await cur.fetchone()
    total = total_row["total"] if total_row else 0

    async with db.execute(
        "SELECT decision, COUNT(*) as cnt FROM security_events GROUP BY decision"
    ) as cur:
        decision_rows = await cur.fetchall()
    decision_counts = {row["decision"]: row["cnt"] for row in decision_rows}

    # Severity counts
    async with db.execute(
        "SELECT severity, COUNT(*) as cnt FROM security_events GROUP BY severity"
    ) as cur:
        sev_rows = await cur.fetchall()
    sev_counts = {row["severity"]: row["cnt"] for row in sev_rows}

    # Unacknowledged alerts
    async with db.execute(
        "SELECT COUNT(*) as cnt FROM alerts WHERE acknowledged = 0"
    ) as cur:
        alert_row = await cur.fetchone()
    unack_alerts = alert_row["cnt"] if alert_row else 0

    # Current WAF config
    async with db.execute(
        "SELECT value FROM firewall_config WHERE key = 'waf_mode'"
    ) as cur:
        mode_row = await cur.fetchone()
    waf_mode = mode_row["value"] if mode_row else "monitor"

    async with db.execute(
        "SELECT value FROM firewall_config WHERE key = 'ml_enabled'"
    ) as cur:
        ml_row = await cur.fetchone()
    ml_enabled = ml_row["value"].lower() in ("true", "1") if ml_row else False

    return DashboardStats(
        total_requests=total,
        allowed=decision_counts.get("ALLOW", 0),
        blocked=decision_counts.get("BLOCK", 0),
        flagged=decision_counts.get("FLAG", 0),
        high_severity=sev_counts.get("high", 0),
        medium_severity=sev_counts.get("medium", 0),
        low_severity=sev_counts.get("low", 0),
        waf_mode=waf_mode,
        ml_enabled=ml_enabled,
        unacknowledged_alerts=unack_alerts,
    )


@router.get("/charts", response_model=DashboardChartData)
async def get_chart_data(
    hours: int = 24,
    db: aiosqlite.Connection = Depends(get_db),
    _: dict = Depends(get_current_user),
):
    """
    Return chart data for:
      - Traffic over time (hourly buckets for the last N hours)
      - Threat category distribution
    """
    # Traffic over time — group by hour
    async with db.execute(
        """
        SELECT
            strftime('%Y-%m-%dT%H:00:00', timestamp) as hour,
            COUNT(*) as total,
            SUM(CASE WHEN decision = 'BLOCK' THEN 1 ELSE 0 END) as blocked,
            SUM(CASE WHEN decision = 'FLAG'  THEN 1 ELSE 0 END) as flagged
        FROM security_events
        WHERE timestamp >= datetime('now', ? || ' hours')
        GROUP BY hour
        ORDER BY hour ASC
        """,
        (f"-{hours}",),
    ) as cur:
        traffic_rows = await cur.fetchall()

    traffic = [
        TrafficPoint(
            timestamp=row["hour"],
            total=row["total"],
            blocked=row["blocked"],
            flagged=row["flagged"],
        )
        for row in traffic_rows
    ]

    # Category distribution (only events with a detected threat)
    async with db.execute(
        """
        SELECT threat_category as category, COUNT(*) as count
        FROM security_events
        WHERE threat_category IS NOT NULL
        GROUP BY threat_category
        ORDER BY count DESC
        """,
    ) as cur:
        cat_rows = await cur.fetchall()

    categories = [
        CategoryCount(category=row["category"], count=row["count"])
        for row in cat_rows
    ]

    return DashboardChartData(
        traffic_over_time=traffic,
        category_distribution=categories,
    )


@router.get("/recent-events")
async def get_recent_events(
    limit: int = 10,
    db: aiosqlite.Connection = Depends(get_db),
    _: dict = Depends(get_current_user),
):
    """Return the most recent security events for the dashboard feed."""
    async with db.execute(
        """
        SELECT event_id, timestamp, method, path, threat_category,
               risk_score, severity, decision, detection_reason
        FROM security_events
        ORDER BY timestamp DESC
        LIMIT ?
        """,
        (min(limit, 50),),
    ) as cur:
        rows = await cur.fetchall()
    return [dict(row) for row in rows]


@router.get("/recent-alerts")
async def get_recent_alerts(
    limit: int = 5,
    db: aiosqlite.Connection = Depends(get_db),
    _: dict = Depends(get_current_user),
):
    """Return the most recent unacknowledged alerts."""
    async with db.execute(
        """
        SELECT id, event_id, message, severity, acknowledged, created_at
        FROM alerts
        ORDER BY created_at DESC
        LIMIT ?
        """,
        (min(limit, 20),),
    ) as cur:
        rows = await cur.fetchall()
    return [dict(row) for row in rows]
