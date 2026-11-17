"""
firewall/rules.py — Pattern-based detection rules for the WAF engine.

Each rule function receives a RequestContext and returns a RuleResult.
Rules are designed to be READ ONLY — they never execute submitted input.

Covered categories:
  - SQL Injection (SQLi)
  - Cross-Site Scripting (XSS)
  - Path Traversal
  - Command Injection (CmdI)
  - Oversized Request
"""
import re
from dataclasses import dataclass, field
from typing import Optional, List


@dataclass
class RequestContext:
    """All inspectable fields of an incoming HTTP request."""
    method: str
    path: str
    query_string: str = ""
    body: str = ""           # Truncated to max_body_size before inspection
    body_size: int = 0
    content_type: str = ""
    user_agent: str = ""
    client_ip: str = ""
    max_body_size: int = 102400  # bytes


@dataclass
class RuleResult:
    matched: bool = False
    category: Optional[str] = None
    reason: Optional[str] = None
    weight: int = 0          # Added to risk score when this rule fires
    rule_name: str = ""


# ── Helper ─────────────────────────────────────────────────────────────────────

def _search(pattern: str, *texts: str, flags: int = re.IGNORECASE) -> bool:
    """Search all supplied text values for a compiled regex pattern."""
    compiled = re.compile(pattern, flags)
    return any(compiled.search(t) for t in texts if t)


# ── SQL Injection Rule ─────────────────────────────────────────────────────────

# These patterns look for common SQLi keywords and structures.
# They are read for pattern matching ONLY — the strings are never executed.
_SQLI_PATTERNS = [
    # Classic UNION-based injection
    r"(\bunion\b.{0,20}\bselect\b)",
    # Boolean-based: OR 1=1, AND 1=1
    r"(\bor\b\s+\d+\s*=\s*\d+)",
    r"(\band\b\s+\d+\s*=\s*\d+)",
    # Statement terminators used to escape context
    r"(--\s|#\s*$|/\*.*?\*/)",
    # DROP / DELETE / INSERT / UPDATE statements
    r"\b(drop|delete|insert\s+into|update\s+\w+\s+set|alter\s+table|create\s+table)\b",
    # Sleep / Benchmark (time-based blind injection)
    r"\b(sleep|benchmark|waitfor\s+delay)\s*\(",
    # Information schema access
    r"\binformation_schema\b",
    # Stacked queries
    r";\s*(select|insert|update|delete|drop|exec)\b",
    # EXEC / xp_cmdshell (MSSQL)
    r"\b(exec|execute|xp_cmdshell)\b",
]

def check_sqli(ctx: RequestContext) -> RuleResult:
    inspectable = [ctx.path, ctx.query_string, ctx.body]
    for pat in _SQLI_PATTERNS:
        if _search(pat, *inspectable):
            return RuleResult(
                matched=True,
                category="SQL_INJECTION",
                reason=f"SQL injection pattern detected: {pat[:60]}",
                weight=80,
                rule_name="sqli_rule",
            )
    return RuleResult(rule_name="sqli_rule")


# ── XSS Rule ──────────────────────────────────────────────────────────────────

_XSS_PATTERNS = [
    r"<\s*script[\s>]",                         # <script ...>
    r"<\s*/\s*script\s*>",                       # </script>
    r"\bon\w+\s*=",                              # onerror= onclick= etc.
    r"javascript\s*:",                           # javascript: URI
    r"<\s*(iframe|object|embed|applet|form)\b",  # dangerous HTML tags
    r"expression\s*\(",                          # CSS expression()
    r"vbscript\s*:",                             # VBScript URI
    r"data\s*:\s*text/html",                     # data: URI with HTML
    r"&#x?[0-9a-f]+;",                          # HTML entity encoding evasion
    r"\beval\s*\(",                              # eval()
    r"document\.(cookie|write|location)",        # Common XSS payloads
]

def check_xss(ctx: RequestContext) -> RuleResult:
    inspectable = [ctx.path, ctx.query_string, ctx.body]
    for pat in _XSS_PATTERNS:
        if _search(pat, *inspectable):
            return RuleResult(
                matched=True,
                category="XSS",
                reason=f"Cross-site scripting pattern detected: {pat[:60]}",
                weight=75,
                rule_name="xss_rule",
            )
    return RuleResult(rule_name="xss_rule")


# ── Path Traversal Rule ───────────────────────────────────────────────────────

_PATH_TRAVERSAL_PATTERNS = [
    r"\.\.[/\\]",                      # ../  or ..\
    r"[/\\]etc[/\\](passwd|shadow)",   # /etc/passwd
    r"[/\\]proc[/\\]",                 # /proc/ (Linux)
    r"[/\\]windows[/\\]system32",      # Windows system dir
    r"%2e%2e[%2f%5c]",                 # URL-encoded ../
    r"\.\.%2f",                        # Mixed encoding
    r"%252e%252e",                     # Double-encoded
]

def check_path_traversal(ctx: RequestContext) -> RuleResult:
    inspectable = [ctx.path, ctx.query_string, ctx.body]
    for pat in _PATH_TRAVERSAL_PATTERNS:
        if _search(pat, *inspectable, flags=re.IGNORECASE):
            return RuleResult(
                matched=True,
                category="PATH_TRAVERSAL",
                reason=f"Path traversal pattern detected: {pat[:60]}",
                weight=70,
                rule_name="path_traversal_rule",
            )
    return RuleResult(rule_name="path_traversal_rule")


# ── Command Injection Rule ────────────────────────────────────────────────────

_CMDI_PATTERNS = [
    r";\s*(ls|dir|cat|type|whoami|id|uname|pwd|wget|curl|nc|netcat|bash|sh|cmd)\b",
    r"\|\s*(ls|dir|cat|type|whoami|id|uname|bash|sh|cmd)\b",
    r"&&\s*(ls|dir|cat|type|whoami|id|bash|sh|cmd)\b",
    r"`[^`]{1,100}`",                  # backtick command substitution
    r"\$\([^)]{1,100}\)",              # $(command) substitution
    r"\b(system|popen|exec|passthru|shell_exec|subprocess)\s*\(",  # code calls
]

def check_cmdi(ctx: RequestContext) -> RuleResult:
    inspectable = [ctx.path, ctx.query_string, ctx.body]
    for pat in _CMDI_PATTERNS:
        if _search(pat, *inspectable):
            return RuleResult(
                matched=True,
                category="COMMAND_INJECTION",
                reason=f"Command injection pattern detected: {pat[:60]}",
                weight=65,
                rule_name="cmdi_rule",
            )
    return RuleResult(rule_name="cmdi_rule")


# ── Oversized Request Rule ────────────────────────────────────────────────────

def check_oversize(ctx: RequestContext) -> RuleResult:
    if ctx.body_size > ctx.max_body_size:
        return RuleResult(
            matched=True,
            category="OVERSIZED_REQUEST",
            reason=f"Request body {ctx.body_size} bytes exceeds limit of {ctx.max_body_size} bytes",
            weight=50,
            rule_name="oversize_rule",
        )
    return RuleResult(rule_name="oversize_rule")


# ── Rule Registry ─────────────────────────────────────────────────────────────

ALL_RULES = [
    ("sqli_enabled",           check_sqli),
    ("xss_enabled",            check_xss),
    ("path_traversal_enabled", check_path_traversal),
    ("cmdi_enabled",           check_cmdi),
    ("oversize_enabled",       check_oversize),  # Always active, uses its own config key
]
