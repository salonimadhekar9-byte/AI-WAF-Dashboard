"""
routers/demo_app.py — The protected demo web application.

This is a simple web application that the WAF protects.
All requests to these routes pass through WAFMiddleware FIRST.

The routes simulate a real web application's endpoints:
  - GET  /demo/          : Home page
  - GET  /demo/search    : Search page (query params inspected)
  - POST /demo/comment   : Submit a comment (body inspected)
  - POST /demo/contact   : Contact form (body inspected)
  - GET  /demo/file      : File fetch (query params inspected)
  - POST /demo/ping      : Ping tool (body inspected)
  - GET  /demo/profile   : User profile

IMPORTANT: These routes do NOT actually:
  - Execute query parameters as database queries
  - Render HTML from user input
  - Read real files from the filesystem
  - Ping external hosts
They just simulate the endpoint behaviour for demonstration.
"""
from fastapi import APIRouter

router = APIRouter(prefix="/demo", tags=["demo-app"])


@router.get("/")
async def demo_home():
    return {
        "app": "Demo Web Application",
        "status": "running",
        "message": "This is the WAF-protected demo application.",
        "note": "All requests to /demo/* are inspected by the WAF engine.",
        "endpoints": ["/demo/search", "/demo/comment", "/demo/contact", "/demo/file", "/demo/ping"],
    }


@router.get("/search")
async def demo_search(q: str = ""):
    """Simulated search endpoint. Query param 'q' is inspected by WAF."""
    # We echo the query param length only — never render raw user input
    return {
        "query_received": True,
        "query_length": len(q),
        "results": [],
        "message": "Search completed (demo — no real database query executed)",
    }


@router.post("/comment")
async def demo_comment(body: dict = None):
    """Simulated comment submission. Body is inspected by WAF."""
    return {
        "comment_received": True,
        "message": "Comment submitted (demo — not stored or rendered)",
    }


@router.post("/contact")
async def demo_contact(body: dict = None):
    """Simulated contact form submission."""
    return {
        "form_received": True,
        "message": "Contact form submitted (demo)",
    }


@router.get("/file")
async def demo_file(name: str = ""):
    """Simulated file access. Parameter 'name' is inspected by WAF."""
    return {
        "file_requested": True,
        "name_length": len(name),
        "message": "File request processed (demo — no real file read)",
    }


@router.post("/ping")
async def demo_ping(body: dict = None):
    """Simulated ping tool. Body is inspected by WAF."""
    return {
        "ping_received": True,
        "message": "Ping processed (demo — no real network request made)",
    }


@router.get("/profile")
async def demo_profile():
    return {
        "user": "demo_user",
        "message": "Profile page (demo)",
    }
