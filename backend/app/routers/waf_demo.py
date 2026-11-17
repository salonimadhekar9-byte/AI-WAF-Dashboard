
"""
waf_demo.py
Educational WAF demo API.

Provides synthetic security tests and demo event statistics.
This is a demonstration, not a production firewall.
"""

import re
import threading
from datetime import datetime, timezone
from urllib.parse import unquote

from fastapi import APIRouter, HTTPException

router = APIRouter(
    prefix="/api/waf-demo",
    tags=["WAF Demo"],
)

_lock = threading.Lock()
_events = []
_next_id = 1

TEST_CASES = [
    {
        "name": "Normal Request",
        "path": "/api/products",
        "description": "A normal product request.",
    },
    {
        "name": "SQL Injection",
        "path": "/products?id=1%20OR%201%3D1",
        "description": "A simulated SQL injection pattern.",
    },
    {
        "name": "Cross-Site Scripting (XSS)",
        "path": "/search?q=%3Cscript%3Ealert(1)%3C/script%3E",
        "description": "A simulated XSS pattern.",
    },
    {
        "name": "Path Traversal",
        "path": "/files/..%2F..%2Fetc%2Fpasswd",
        "description": "A simulated path traversal pattern.",
    },
]


def inspect_request(path: str) -> dict:
    """Inspect a synthetic request path using demo detection patterns."""

    decoded_path = path

    # Decode encoded characters to expose common test patterns.
    for _ in range(3):
        decoded_path = unquote(decoded_path)

    checks = [
        (
            "SQL Injection",
            r"\bunion\s+select\b|\bor\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+",
        ),
        (
            "Cross-Site Scripting (XSS)",
            r"<\s*script\b|javascript\s*:|onerror\s*=",
        ),
        (
            "Path Traversal",
            r"\.\./|\.\.\\",
        ),
        (
            "Command Injection",
            r";\s*(?:cat|whoami|ping)\b|\|\s*(?:cat|whoami)\b",
        ),
    ]

    for attack_type, pattern in checks:
        if re.search(pattern, decoded_path, re.IGNORECASE):
            return {
                "status": "BLOCKED",
                "attack_type": attack_type,
                "severity": "HIGH",
                "reason": f"Demo detection matched: {attack_type}",
            }

    return {
        "status": "ALLOWED",
        "attack_type": "Normal Traffic",
        "severity": "INFO",
        "reason": "No configured demo pattern detected.",
    }


def record_event(test_case: dict) -> dict:
    """Inspect a test case and save its result in memory."""

    global _next_id

    result = inspect_request(test_case["path"])

    with _lock:
        event = {
            "id": _next_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "name": test_case["name"],
            "path": test_case["path"],
            "description": test_case["description"],
            **result,
        }

        _next_id += 1
        _events.insert(0, event)

        # Keep the latest 100 demo events.
        del _events[100:]

    return event


@router.get("/health")
def demo_health():
    """Check whether the WAF demo API is available."""

    return {
        "status": "ok",
        "message": "WAF demo API is running",
    }


@router.get("/tests")
def get_tests():
    """List the available synthetic security tests."""

    return {
        "total_tests": len(TEST_CASES),
        "tests": [
            {
                "index": index,
                **test_case,
            }
            for index, test_case in enumerate(TEST_CASES)
        ],
    }


@router.get("/events")
def get_events():
    """Return the recorded demo events."""

    with _lock:
        return list(_events)


@router.get("/stats")
def get_stats():
    """Return summary counts for the recorded demo events."""

    with _lock:
        current_events = list(_events)

    blocked = sum(
        1 for event in current_events
        if event["status"] == "BLOCKED"
    )
    allowed = sum(
        1 for event in current_events
        if event["status"] == "ALLOWED"
    )

    return {
        "total_requests": len(current_events),
        "allowed_requests": allowed,
        "blocked_requests": blocked,
        "security_events": blocked,
    }


@router.post("/run/{test_index}")
def run_single_test(test_index: int):
    """Run one synthetic test by its zero-based index."""

    if test_index < 0 or test_index >= len(TEST_CASES):
        raise HTTPException(
            status_code=404,
            detail="Invalid test index. Use an index from 0 to 3.",
        )

    return record_event(TEST_CASES[test_index])


@router.post("/run")
def run_all_tests():
    """Run all four synthetic tests and return their results."""

    results = [
        record_event(test_case)
        for test_case in TEST_CASES
    ]

    return {
        "message": "WAF demo completed",
        "results": results,
        "stats": get_stats(),
    }


@router.post("/reset")
def reset_demo():
    """Clear the in-memory demo events."""

    global _next_id

    with _lock:
        _events.clear()
        _next_id = 1

    return {
        "message": "Demo events cleared",
    }
