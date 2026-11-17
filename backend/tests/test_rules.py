"""
tests/test_rules.py — Unit tests for firewall detection rules.

All payloads here are harmless test strings.
They are NEVER executed or sent to external systems.
"""
import pytest
from app.firewall.rules import (
    RequestContext, check_sqli, check_xss,
    check_path_traversal, check_cmdi, check_oversize,
)


def make_ctx(**kwargs) -> RequestContext:
    defaults = dict(method="GET", path="/test", query_string="", body="",
                    body_size=0, content_type="", user_agent="", client_ip="127.0.0.1")
    defaults.update(kwargs)
    return RequestContext(**defaults)


# ── SQLi Tests ────────────────────────────────────────────────────────────────

class TestSQLiRule:
    def test_union_select_detected(self):
        ctx = make_ctx(query_string="id=1 UNION SELECT username,password FROM users--")
        result = check_sqli(ctx)
        assert result.matched
        assert result.category == "SQL_INJECTION"

    def test_or_1_equals_1_detected(self):
        ctx = make_ctx(query_string="id=1 OR 1=1")
        result = check_sqli(ctx)
        assert result.matched

    def test_drop_table_detected(self):
        ctx = make_ctx(body="'; DROP TABLE users--")
        result = check_sqli(ctx)
        assert result.matched

    def test_sleep_detected(self):
        ctx = make_ctx(query_string="id=1 AND SLEEP(5)--")
        result = check_sqli(ctx)
        assert result.matched

    def test_normal_query_not_flagged(self):
        ctx = make_ctx(query_string="q=python+tutorial&page=1")
        result = check_sqli(ctx)
        assert not result.matched

    def test_normal_search_not_flagged(self):
        ctx = make_ctx(query_string="q=select+all+items")
        # "select" alone in a search query — the rule looks for SELECT near FROM
        # A bare "select" in ordinary text should not trigger
        result = check_sqli(ctx)
        # This is intentionally lenient — check the result honestly
        # "select all items" does NOT match our patterns (needs FROM or context)
        assert not result.matched


# ── XSS Tests ─────────────────────────────────────────────────────────────────

class TestXSSRule:
    def test_script_tag_detected(self):
        ctx = make_ctx(body="<script>alert('xss')</script>")
        result = check_xss(ctx)
        assert result.matched
        assert result.category == "XSS"

    def test_onerror_detected(self):
        ctx = make_ctx(query_string="name=<img src=x onerror=alert(1)>")
        result = check_xss(ctx)
        assert result.matched

    def test_javascript_uri_detected(self):
        ctx = make_ctx(query_string="redirect=javascript:alert(1)")
        result = check_xss(ctx)
        assert result.matched

    def test_iframe_detected(self):
        ctx = make_ctx(body="<iframe src='evil.com'></iframe>")
        result = check_xss(ctx)
        assert result.matched

    def test_normal_html_not_flagged(self):
        ctx = make_ctx(body='{"message": "Hello, world!"}')
        result = check_xss(ctx)
        assert not result.matched


# ── Path Traversal Tests ──────────────────────────────────────────────────────

class TestPathTraversalRule:
    def test_dotdot_slash_detected(self):
        ctx = make_ctx(query_string="file=../../etc/passwd")
        result = check_path_traversal(ctx)
        assert result.matched
        assert result.category == "PATH_TRAVERSAL"

    def test_etc_passwd_in_path_detected(self):
        ctx = make_ctx(path="/download", query_string="name=/etc/passwd")
        result = check_path_traversal(ctx)
        assert result.matched

    def test_url_encoded_traversal_detected(self):
        ctx = make_ctx(query_string="file=%2e%2e%2fetc%2fpasswd")
        result = check_path_traversal(ctx)
        assert result.matched

    def test_normal_path_not_flagged(self):
        ctx = make_ctx(query_string="file=report.pdf")
        result = check_path_traversal(ctx)
        assert not result.matched


# ── Command Injection Tests ───────────────────────────────────────────────────

class TestCmdIRule:
    def test_semicolon_whoami_detected(self):
        ctx = make_ctx(body="host=127.0.0.1; whoami")
        result = check_cmdi(ctx)
        assert result.matched
        assert result.category == "COMMAND_INJECTION"

    def test_pipe_cat_detected(self):
        ctx = make_ctx(body="target=example.com | cat /etc/passwd")
        result = check_cmdi(ctx)
        assert result.matched

    def test_normal_body_not_flagged(self):
        ctx = make_ctx(body='{"name": "Alice", "message": "Nice website!"}')
        result = check_cmdi(ctx)
        assert not result.matched


# ── Oversize Tests ────────────────────────────────────────────────────────────

class TestOversizeRule:
    def test_oversized_body_detected(self):
        ctx = make_ctx(body_size=200000, max_body_size=102400)
        result = check_oversize(ctx)
        assert result.matched
        assert result.category == "OVERSIZED_REQUEST"

    def test_normal_size_not_flagged(self):
        ctx = make_ctx(body_size=1024, max_body_size=102400)
        result = check_oversize(ctx)
        assert not result.matched
