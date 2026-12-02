"""
main.py — FastAPI application entry point.

Registers:
  - CORS middleware (restricted to localhost:5173)
  - WAF middleware (for /demo/* routes)
  - All API routers
  - Startup event (database initialisation)
  - Health check endpoint
"""
import logging
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.config import settings
from app.database import init_db
from app.middleware.waf_middleware import WAFMiddleware
from app.routers import auth, dashboard, events, alerts, firewall, demo_app, waf_demo

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Run database initialisation on startup."""
    logger.info("Starting AI-WAF backend...")
    await init_db()
    logger.info("Database ready. WAF mode: %s", settings.waf_mode)
    yield
    logger.info("AI-WAF backend shutting down.")
       
app = FastAPI(
    title="AI-Powered WAF",
    description=(
        "Web Application Firewall with Security Monitoring Dashboard. "
        "Protects the local /demo/* application. "
        "Does NOT protect external websites."
    ),
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json"
)

    version="1.0.0",
    lifespan=lifespan,
    docs_url="/api/docs",
    redoc_url="/api/redoc",
)

# ── CORS — restricted to the configured local frontend origins ────────────────
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins(),
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "Accept"],
)

# ── WAF Middleware — inspects /demo/* requests ────────────────────────────────
app.add_middleware(WAFMiddleware)

# ── API Routers ───────────────────────────────────────────────────────────────
app.include_router(auth.router)
app.include_router(dashboard.router)
app.include_router(events.router)
app.include_router(alerts.router)
app.include_router(firewall.router)
app.include_router(demo_app.router)
app.include_router(waf_demo.router)


@app.get("/api/health")
async def health_check():
    """
    Health check endpoint.
    Returns 200 OK when the backend is running.
    The frontend polls this to show connection status.
    """
    return {
        "status": "healthy",
        "service": "AI-WAF Backend",
        "waf_mode": settings.waf_mode,
        "version": "1.0.0",
    }
