"""
middleware/waf_middleware.py — FastAPI middleware that intercepts requests
destined for the /demo/* protected application routes and runs them through
the WAF engine BEFORE the route handler executes.

How it works:
  1. All requests to paths starting with /demo/ are intercepted.
  2. The raw request body is read (with size enforcement).
  3. The WAF engine inspects the request.
  4. The InspectionResult is logged to the database.
  5. If the decision is BLOCK (blocking mode only), a 403 response is returned
     immediately — the route handler is never called.
  6. For ALLOW or FLAG, the request continues to the route handler.

The WAF only protects /demo/* routes. Other routes (the admin API) are NOT
routed through this middleware, which is the correct design.
"""
import logging
import json
from typing import Optional
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse
import aiosqlite

from app.firewall.engine import inspect_request, WAFConfig, InspectionResult
from app.config import settings
from app.database import DB_PATH

logger = logging.getLogger(__name__)

# Module-level DB path (middleware runs outside dependency injection)
_DB_PATH = DB_PATH


async def _load_waf_config_from_db() -> WAFConfig:
    """Load current WAF config from the database."""
    try:
        async with aiosqlite.connect(_DB_PATH) as db:
            db.row_factory = aiosqlite.Row
            async with db.execute(
                "SELECT key, value FROM firewall_config"
            ) as cur:
                rows = await cur.fetchall()
            conf = {row["key"]: row["value"] for row in rows}

        def _bool(v: str) -> bool:
            return v.lower() in ("true", "1", "yes")

        return WAFConfig(
            waf_mode=conf.get("waf_mode", settings.waf_mode),
            max_body_size=int(conf.get("max_body_size", settings.waf_max_body_size)),
            rate_limit=int(conf.get("rate_limit", settings.waf_rate_limit)),
            rate_window=int(conf.get("rate_window", settings.waf_rate_window)),
            sqli_enabled=_bool(conf.get("sqli_enabled", "true")),
            xss_enabled=_bool(conf.get("xss_enabled", "true")),
            path_traversal_enabled=_bool(conf.get("path_traversal_enabled", "true")),
            cmdi_enabled=_bool(conf.get("cmdi_enabled", "true")),
            ml_enabled=_bool(conf.get("ml_enabled", "false")),
            ml_threshold=float(conf.get("ml_threshold", "0.7")),
        )
    except Exception as e:
        logger.error("Failed to load WAF config from DB: %s — using defaults", e)
        return WAFConfig()


async def _log_event(result: InspectionResult) -> None:
    """Persist the inspection result to the security_events table."""
    try:
        async with aiosqlite.connect(_DB_PATH) as db:
            await db.execute(
                """INSERT OR IGNORE INTO security_events (
                    event_id, timestamp, method, path, query_params,
                    content_type, body_size, client_id, threat_category,
                    risk_score, severity, detection_reason, decision,
                    rule_triggered, ml_score, waf_mode
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    result.event_id, result.timestamp, result.method,
                    result.path, result.query_params, result.content_type,
                    result.body_size, result.client_id, result.threat_category,
                    result.risk_score, result.severity, result.detection_reason,
                    result.decision, result.rule_triggered, result.ml_score,
                    result.waf_mode,
                ),
            )
            # Create an alert for high-severity events
            if result.severity == "high":
                msg = (
                    f"{result.threat_category or 'Threat'} detected: "
                    f"{result.detection_reason or 'High risk score'} "
                    f"(score={result.risk_score})"
                )
                await db.execute(
                    """INSERT INTO alerts (event_id, message, severity)
                       VALUES (?, ?, ?)""",
                    (result.event_id, msg[:500], result.severity),
                )
            await db.commit()
    except Exception as e:
        logger.error("Failed to log WAF event: %s", e)


class WAFMiddleware(BaseHTTPMiddleware):
    """
    Starlette middleware that applies WAF inspection to /demo/* routes.
    """

    async def dispatch(self, request: Request, call_next):
        # Only inspect requests to the protected demo application
        if not request.url.path.startswith("/demo"):
            return await call_next(request)

        # ── IP Block check ────────────────────────────────────────────────
        # Extract the real client IP
        client_ip_raw = (
            request.headers.get("x-forwarded-for", "").split(",")[0].strip()
            or (request.client.host if request.client else "unknown")
        )
        try:
            async with aiosqlite.connect(_DB_PATH) as _db:
                _db.row_factory = aiosqlite.Row
                async with _db.execute(
                    "SELECT reason FROM blocked_ips WHERE ip = ?", (client_ip_raw,)
                ) as _cur:
                    blocked_row = await _cur.fetchone()
            if blocked_row:
                return JSONResponse(
                    status_code=403,
                    content={
                        "blocked": True,
                        "reason": f"IP address {client_ip_raw} is blocked: {blocked_row['reason']}",
                        "message": "Your IP address has been blocked by the Web Application Firewall.",
                    },
                )
        except Exception as e:
            logger.warning("IP block check failed: %s", e)

        # Load current config on each request (enables live config changes)
        config = await _load_waf_config_from_db()

        # Read and size-limit the request body
        try:
            raw_body = await request.body()
            body_text = raw_body[:config.max_body_size].decode("utf-8", errors="replace")
        except Exception:
            body_text = ""

        # Reuse the already-extracted client IP
        client_ip = client_ip_raw
        query_string = str(request.url.query) if request.url.query else ""
        content_type = request.headers.get("content-type", "")
        user_agent = request.headers.get("user-agent", "")[:256]

        # Run the WAF engine (pure inspection — no execution of body content)
        result = inspect_request(
            method=request.method,
            path=request.url.path,
            query_string=query_string,
            body=body_text,
            content_type=content_type,
            user_agent=user_agent,
            client_ip=client_ip,
            config=config,
        )

        # Log the event asynchronously
        await _log_event(result)

        # Enforce blocking decision
        if result.decision == "BLOCK":
            return JSONResponse(
                status_code=403,
                content={
                    "blocked": True,
                    "event_id": result.event_id,
                    "reason": result.detection_reason or "Request blocked by WAF",
                    "category": result.threat_category,
                    "risk_score": result.risk_score,
                    "message": "Your request was blocked by the Web Application Firewall.",
                },
            )

        # For ALLOW and FLAG, pass the request through
        # We need to reconstruct the body since we consumed it
        async def receive():
            return {"type": "http.request", "body": raw_body, "more_body": False}

        request._receive = receive
        response = await call_next(request)

        # Add WAF info headers to flagged responses
        if result.decision == "FLAG":
            response.headers["X-WAF-Event-ID"] = result.event_id
            response.headers["X-WAF-Decision"] = "FLAG"

        return response
