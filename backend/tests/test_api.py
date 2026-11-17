"""
tests/test_api.py — Integration tests for dashboard, events, and firewall APIs.
"""
import pytest
import pytest_asyncio


@pytest.mark.asyncio
async def test_health_check(client, db):
    resp = await client.get("/api/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "healthy"


@pytest.mark.asyncio
async def test_dashboard_stats_empty(auth_client):
    resp = await auth_client.get("/api/dashboard/stats")
    assert resp.status_code == 200
    data = resp.json()
    assert data["total_requests"] == 0
    assert data["allowed"] == 0
    assert data["blocked"] == 0


@pytest.mark.asyncio
async def test_events_list_empty(auth_client):
    resp = await auth_client.get("/api/events")
    assert resp.status_code == 200
    data = resp.json()
    assert data["events"] == []
    assert data["total"] == 0


@pytest.mark.asyncio
async def test_firewall_config_readable(auth_client):
    resp = await auth_client.get("/api/firewall/config")
    assert resp.status_code == 200
    data = resp.json()
    assert "waf_mode" in data
    assert data["waf_mode"] in ("monitor", "blocking")


@pytest.mark.asyncio
async def test_firewall_config_update(auth_client):
    resp = await auth_client.patch(
        "/api/firewall/config",
        json={"waf_mode": "blocking"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["waf_mode"] == "blocking"


@pytest.mark.asyncio
async def test_firewall_config_invalid_mode(auth_client):
    resp = await auth_client.patch(
        "/api/firewall/config",
        json={"waf_mode": "invalid_mode"},
    )
    assert resp.status_code == 422  # Validation error


@pytest.mark.asyncio
async def test_generate_test_events(auth_client):
    resp = await auth_client.post("/api/firewall/generate-test-events")
    assert resp.status_code == 200
    data = resp.json()
    assert data["generated"] > 0


@pytest.mark.asyncio
async def test_events_populated_after_test_events(auth_client):
    # Generate some events first
    await auth_client.post("/api/firewall/generate-test-events")

    # Now check that dashboard stats are non-zero
    resp = await auth_client.get("/api/dashboard/stats")
    assert resp.status_code == 200
    data = resp.json()
    assert data["total_requests"] > 0


@pytest.mark.asyncio
async def test_events_filter_by_severity(auth_client):
    await auth_client.post("/api/firewall/generate-test-events")
    resp = await auth_client.get("/api/events?severity=high")
    assert resp.status_code == 200
    data = resp.json()
    # All returned events should be high severity
    for event in data["events"]:
        assert event["severity"] == "high"


@pytest.mark.asyncio
async def test_demo_app_normal_request(client, db):
    """Normal request to demo app should succeed (WAF allows it)."""
    resp = await client.get("/demo/")
    assert resp.status_code == 200
    data = resp.json()
    assert "app" in data


@pytest.mark.asyncio
async def test_demo_app_sqli_in_blocking_mode(auth_client):
    """SQLi to demo app in blocking mode should return 403."""
    # Switch to blocking mode
    await auth_client.patch("/api/firewall/config", json={"waf_mode": "blocking"})

    # Send a request with SQLi payload to the demo app
    resp = await auth_client.get(
        "/demo/search?q=1+UNION+SELECT+username,password+FROM+users--"
    )
    assert resp.status_code == 403
    data = resp.json()
    assert data["blocked"] is True
    assert data["category"] == "SQL_INJECTION"


@pytest.mark.asyncio
async def test_event_detail_endpoint(auth_client):
    """Generate an event, then fetch its details by event_id."""
    # Generate test events
    gen_resp = await auth_client.post("/api/firewall/generate-test-events")
    assert gen_resp.status_code == 200

    # Get events list
    list_resp = await auth_client.get("/api/events")
    events = list_resp.json()["events"]
    assert len(events) > 0

    # Fetch detail for first event
    eid = events[0]["event_id"]
    detail_resp = await auth_client.get(f"/api/events/{eid}")
    assert detail_resp.status_code == 200
    assert detail_resp.json()["event_id"] == eid


@pytest.mark.asyncio
async def test_event_not_found(auth_client):
    resp = await auth_client.get("/api/events/nonexistent-event-id")
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_alerts_list(auth_client):
    # Generate test events (creates high-severity alerts)
    await auth_client.post("/api/firewall/generate-test-events")
    resp = await auth_client.get("/api/alerts")
    assert resp.status_code == 200
    assert isinstance(resp.json(), list)


@pytest.mark.asyncio
async def test_chart_data_endpoint(auth_client):
    resp = await auth_client.get("/api/dashboard/charts")
    assert resp.status_code == 200
    data = resp.json()
    assert "traffic_over_time" in data
    assert "category_distribution" in data
