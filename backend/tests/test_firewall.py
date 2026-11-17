"""
tests/test_firewall.py — Integration tests for the WAF engine.
Tests ALLOW, FLAG, and BLOCK decisions with different modes and payloads.
"""
import pytest
from app.firewall.engine import inspect_request, WAFConfig
from app.firewall.scorer import classify_severity, decide_action


class TestWAFEngine:
    def test_normal_request_allowed(self):
        config = WAFConfig(waf_mode="blocking")
        result = inspect_request("GET", "/demo/", config=config, client_ip="1.2.3.4")
        assert result.decision == "ALLOW"
        assert result.risk_score < 40
        assert result.severity == "low"

    def test_sqli_blocked_in_blocking_mode(self):
        config = WAFConfig(waf_mode="blocking")
        result = inspect_request(
            "GET", "/demo/search",
            query_string="q=1 UNION SELECT username,password FROM users--",
            config=config, client_ip="1.2.3.5"
        )
        assert result.decision == "BLOCK"
        assert result.threat_category == "SQL_INJECTION"
        assert result.risk_score >= 70

    def test_sqli_flagged_in_monitor_mode(self):
        config = WAFConfig(waf_mode="monitor")
        result = inspect_request(
            "GET", "/demo/search",
            query_string="q=1 UNION SELECT * FROM users--",
            config=config, client_ip="1.2.3.6"
        )
        # In monitor mode, even dangerous requests are flagged (not blocked)
        assert result.decision == "FLAG"
        assert result.threat_category == "SQL_INJECTION"

    def test_xss_detected(self):
        config = WAFConfig(waf_mode="blocking")
        result = inspect_request(
            "POST", "/demo/comment",
            body="<script>alert('xss')</script>",
            config=config, client_ip="1.2.3.7"
        )
        assert result.decision == "BLOCK"
        assert result.threat_category == "XSS"

    def test_path_traversal_detected(self):
        config = WAFConfig(waf_mode="blocking")
        result = inspect_request(
            "GET", "/demo/file",
            query_string="name=../../etc/passwd",
            config=config, client_ip="1.2.3.8"
        )
        assert result.decision == "BLOCK"
        assert result.threat_category == "PATH_TRAVERSAL"

    def test_event_id_is_unique(self):
        config = WAFConfig()
        r1 = inspect_request("GET", "/demo/", config=config, client_ip="1.2.3.9")
        r2 = inspect_request("GET", "/demo/", config=config, client_ip="1.2.3.9")
        assert r1.event_id != r2.event_id

    def test_client_id_is_anonymised(self):
        config = WAFConfig()
        result = inspect_request("GET", "/demo/", config=config, client_ip="192.168.1.100")
        # Client ID should NOT be the raw IP address
        assert result.client_id != "192.168.1.100"
        # It should be a hex string (sha256 prefix)
        assert all(c in "0123456789abcdef" for c in result.client_id)

    def test_disabled_rule_not_triggered(self):
        config = WAFConfig(waf_mode="blocking", sqli_enabled=False)
        result = inspect_request(
            "GET", "/demo/search",
            query_string="q=1 UNION SELECT * FROM users--",
            config=config, client_ip="1.2.3.10"
        )
        # SQLi rule disabled — should allow
        assert result.decision == "ALLOW"
        assert result.threat_category is None


class TestScorer:
    def test_severity_classification(self):
        assert classify_severity(80) == "high"
        assert classify_severity(70) == "high"
        assert classify_severity(69) == "medium"
        assert classify_severity(40) == "medium"
        assert classify_severity(39) == "low"
        assert classify_severity(0) == "low"

    def test_decide_blocking_mode(self):
        assert decide_action(80, "blocking", True) == "BLOCK"
        assert decide_action(50, "blocking", True) == "FLAG"
        assert decide_action(10, "blocking", False) == "ALLOW"

    def test_decide_monitor_mode(self):
        # In monitor mode, nothing is blocked
        assert decide_action(90, "monitor", True) == "FLAG"
        assert decide_action(50, "monitor", True) == "FLAG"
        assert decide_action(10, "monitor", False) == "ALLOW"
