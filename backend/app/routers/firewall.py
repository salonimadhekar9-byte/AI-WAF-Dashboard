"""
routers/firewall.py — Firewall configuration, status, IP blocking, and test events.
"""
import re
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, field_validator
import aiosqlite

from app.auth import get_current_user
from app.database import get_db
from app.models import FirewallConfig, FirewallConfigUpdate
from app.firewall.engine import inspect_request, WAFConfig

router = APIRouter(prefix="/api/firewall", tags=["firewall"])

# ── Helpers ───────────────────────────────────────────────────────────────────

def _to_bool(v: str) -> bool:
    return v.lower() in ("true", "1", "yes")


async def _load_config(db: aiosqlite.Connection) -> dict:
    async with db.execute("SELECT key, value FROM firewall_config") as cur:
        rows = await cur.fetchall()
    return {row["key"]: row["value"] for row in rows}


# ── Firewall Config ───────────────────────────────────────────────────────────

@router.get("/config", response_model=FirewallConfig)
async def get_config(
    db: aiosqlite.Connection = Depends(get_db),
    _: dict = Depends(get_current_user),
):
    """Return the current WAF configuration."""
    conf = await _load_config(db)
    return FirewallConfig(
        waf_mode=conf.get("waf_mode", "monitor"),
        max_body_size=int(conf.get("max_body_size", "102400")),
        rate_limit=int(conf.get("rate_limit", "60")),
        rate_window=int(conf.get("rate_window", "60")),
        sqli_enabled=_to_bool(conf.get("sqli_enabled", "true")),
        xss_enabled=_to_bool(conf.get("xss_enabled", "true")),
        path_traversal_enabled=_to_bool(conf.get("path_traversal_enabled", "true")),
        cmdi_enabled=_to_bool(conf.get("cmdi_enabled", "true")),
        ml_enabled=_to_bool(conf.get("ml_enabled", "false")),
        ml_threshold=float(conf.get("ml_threshold", "0.7")),
    )


@router.patch("/config", response_model=FirewallConfig)
async def update_config(
    updates: FirewallConfigUpdate,
    db: aiosqlite.Connection = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    """
    Update WAF configuration.
    Only provided fields are updated (partial update / PATCH semantics).
    """
    update_map = updates.model_dump(exclude_none=True)
    if not update_map:
        raise HTTPException(status_code=400, detail="No fields to update")

    for key, value in update_map.items():
        str_value = str(value).lower() if isinstance(value, bool) else str(value)
        await db.execute(
            """INSERT INTO firewall_config(key, value, updated_at)
               VALUES(?, ?, datetime('now'))
               ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at""",
            (key, str_value),
        )

    await db.execute(
        "INSERT INTO audit_log(actor, action, detail) VALUES(?, ?, ?)",
        (current_user["username"], "config_update", str(update_map)),
    )
    await db.commit()
    return await get_config(db, current_user)


@router.get("/status")
async def get_status(
    db: aiosqlite.Connection = Depends(get_db),
    _: dict = Depends(get_current_user),
):
    """Return a quick firewall status summary."""
    conf = await _load_config(db)
    async with db.execute(
        "SELECT COUNT(*) as cnt FROM security_events WHERE timestamp >= datetime('now','-1 hour')"
    ) as cur:
        row = await cur.fetchone()
    last_hour = row["cnt"] if row else 0

    async with db.execute("SELECT COUNT(*) as cnt FROM blocked_ips") as cur:
        ip_row = await cur.fetchone()
    blocked_ip_count = ip_row["cnt"] if ip_row else 0

    return {
        "status": "active",
        "waf_mode": conf.get("waf_mode", "monitor"),
        "ml_enabled": _to_bool(conf.get("ml_enabled", "false")),
        "events_last_hour": last_hour,
        "blocked_ip_count": blocked_ip_count,
    }


# ── IP Blocking ───────────────────────────────────────────────────────────────

_IP_PATTERN = re.compile(
    r"^(\d{1,3}\.){3}\d{1,3}$"           # IPv4
    r"|^[0-9a-fA-F:]{3,39}$"             # IPv6 (basic)
)


class BlockIPRequest(BaseModel):
    ip: str
    reason: str = "Manual block by admin"

    @field_validator("ip")
    @classmethod
    def validate_ip(cls, v: str) -> str:
        v = v.strip()
        if not _IP_PATTERN.match(v):
            raise ValueError("Invalid IP address format")
        if v.count(".") == 3:
            octets = v.split(".")
            if not all(0 <= int(o) <= 255 for o in octets):
                raise ValueError("Invalid IPv4 address")
        return v


@router.get("/blocked-ips")
async def list_blocked_ips(
    db: aiosqlite.Connection = Depends(get_db),
    _: dict = Depends(get_current_user),
):
    """List all blocked IP addresses."""
    async with db.execute(
        "SELECT ip, reason, blocked_by, blocked_at FROM blocked_ips ORDER BY blocked_at DESC"
    ) as cur:
        rows = await cur.fetchall()
    return [dict(row) for row in rows]


@router.post("/blocked-ips", status_code=201)
async def block_ip(
    body: BlockIPRequest,
    db: aiosqlite.Connection = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    """Block an IP address."""
    # Check if already blocked
    async with db.execute("SELECT ip FROM blocked_ips WHERE ip = ?", (body.ip,)) as cur:
        if await cur.fetchone():
            raise HTTPException(status_code=409, detail=f"{body.ip} is already blocked")

    await db.execute(
        "INSERT INTO blocked_ips(ip, reason, blocked_by) VALUES(?, ?, ?)",
        (body.ip, body.reason[:500], current_user["username"]),
    )
    await db.execute(
        "INSERT INTO audit_log(actor, action, detail, ip) VALUES(?, ?, ?, ?)",
        (current_user["username"], "block_ip", body.reason, body.ip),
    )
    await db.commit()
    return {"message": f"{body.ip} has been blocked", "ip": body.ip}


@router.delete("/blocked-ips/{ip}")
async def unblock_ip(
    ip: str,
    db: aiosqlite.Connection = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    """Remove an IP from the block list."""
    async with db.execute("SELECT ip FROM blocked_ips WHERE ip = ?", (ip,)) as cur:
        if not await cur.fetchone():
            raise HTTPException(status_code=404, detail=f"{ip} is not in the block list")

    await db.execute("DELETE FROM blocked_ips WHERE ip = ?", (ip,))
    await db.execute(
        "INSERT INTO audit_log(actor, action, detail, ip) VALUES(?, ?, ?, ?)",
        (current_user["username"], "unblock_ip", "IP removed from block list", ip),
    )
    await db.commit()
    return {"message": f"{ip} has been unblocked"}


# ── Test Event Generator ──────────────────────────────────────────────────────

_TEST_SCENARIOS = [
    {
        "name": "Normal GET request",
        "method": "GET",
        "path": "/demo/",
        "query_string": "",
        "body": "",
        "expected_decision": "ALLOW",
    },
    {
        "name": "SQL Injection (UNION SELECT)",
        "method": "GET",
        "path": "/demo/search",
        "query_string": "q=1 UNION SELECT username,password FROM users--",
        "body": "",
        "expected_decision": "BLOCK/FLAG",
    },
    {
        "name": "XSS (script tag)",
        "method": "POST",
        "path": "/demo/comment",
        "query_string": "",
        "body": "<script>alert('xss')</script>",
        "expected_decision": "BLOCK/FLAG",
    },
    {
        "name": "Path Traversal",
        "method": "GET",
        "path": "/demo/file",
        "query_string": "name=../../etc/passwd",
        "body": "",
        "expected_decision": "BLOCK/FLAG",
    },
    {
        "name": "Command Injection",
        "method": "POST",
        "path": "/demo/ping",
        "query_string": "",
        "body": "host=127.0.0.1; whoami",
        "expected_decision": "FLAG",
    },
    {
        "name": "Normal POST request",
        "method": "POST",
        "path": "/demo/contact",
        "query_string": "",
        "body": '{"name": "Alice", "message": "Hello!"}',
        "expected_decision": "ALLOW",
    },
]


@router.post("/generate-test-events")
async def generate_test_events(
    db: aiosqlite.Connection = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    """
    Generate demonstration security events using predefined, harmless test strings.
    This endpoint is for LOCAL DEMONSTRATION ONLY.
    It does NOT send traffic to any external website.
    """
    from app.middleware.waf_middleware import _load_waf_config_from_db, _log_event

    config = await _load_waf_config_from_db()
    results = []

    for scenario in _TEST_SCENARIOS:
        result = inspect_request(
            method=scenario["method"],
            path=scenario["path"],
            query_string=scenario["query_string"],
            body=scenario["body"],
            client_ip="127.0.0.1",
            config=config,
        )
        await _log_event(result)
        results.append({
            "scenario": scenario["name"],
            "decision": result.decision,
            "risk_score": result.risk_score,
            "severity": result.severity,
            "category": result.threat_category,
            "event_id": result.event_id,
        })

    await db.execute(
        "INSERT INTO audit_log(actor, action, detail) VALUES(?, ?, ?)",
        (current_user["username"], "generate_test_events", f"{len(results)} events created"),
    )
    await db.commit()
    return {"generated": len(results), "events": results}
