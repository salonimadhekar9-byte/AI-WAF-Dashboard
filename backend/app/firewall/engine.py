"""
firewall/engine.py — Main WAF inspection engine.

This module orchestrates the full inspection pipeline:
  1. Build a RequestContext from raw request data.
  2. Run all enabled detection rules.
  3. Check rate limiting.
  4. (Optional) Run ML classifier.
  5. Calculate risk score and severity.
  6. Determine the decision (ALLOW / FLAG / BLOCK).
  7. Build and return a complete InspectionResult for logging.

The engine never executes or interprets submitted input as code.
"""
import uuid
import hashlib
import logging
from datetime import datetime, timezone
from dataclasses import dataclass, field
from typing import Optional, List, Dict, Any

from app.firewall.rules import (
    RequestContext, RuleResult, ALL_RULES,
    check_sqli, check_xss, check_path_traversal, check_cmdi, check_oversize,
)
from app.firewall.scorer import ScoringInput, calculate_risk_score, classify_severity, decide_action
from app.firewall.rate_limiter import rate_limiter

logger = logging.getLogger(__name__)


@dataclass
class InspectionResult:
    """The complete output of a WAF inspection."""
    event_id: str
    timestamp: str
    method: str
    path: str
    query_params: Optional[str]
    content_type: Optional[str]
    body_size: int
    client_id: str            # Privacy-safe hash of client IP
    threat_category: Optional[str]
    risk_score: int
    severity: str
    detection_reason: Optional[str]
    decision: str             # ALLOW | FLAG | BLOCK
    rule_triggered: Optional[str]
    ml_score: Optional[float]
    waf_mode: str


@dataclass
class WAFConfig:
    """Snapshot of active WAF configuration used during one inspection."""
    waf_mode: str = "monitor"
    max_body_size: int = 102400
    rate_limit: int = 60
    rate_window: int = 60
    sqli_enabled: bool = True
    xss_enabled: bool = True
    path_traversal_enabled: bool = True
    cmdi_enabled: bool = True
    ml_enabled: bool = False
    ml_threshold: float = 0.7


def _anonymise_ip(ip: str) -> str:
    """Return a one-way hash of the client IP for privacy-safe logging."""
    return hashlib.sha256(ip.encode()).hexdigest()[:16]


def _safe_body_preview(body: str, max_size: int) -> str:
    """
    Return a truncated, safe preview of the request body for pattern inspection.
    We inspect only up to max_size characters.
    We do NOT execute or render the body content.
    """
    return body[:max_size] if body else ""


def inspect_request(
    method: str,
    path: str,
    query_string: str = "",
    body: str = "",
    content_type: str = "",
    user_agent: str = "",
    client_ip: str = "unknown",
    config: Optional[WAFConfig] = None,
    ml_classifier=None,  # Optional: callable that returns (score, label)
) -> InspectionResult:
    """
    Perform a full WAF inspection of an HTTP request.

    Parameters:
        method       : HTTP method (GET, POST, etc.)
        path         : Request URL path
        query_string : Raw query string
        body         : Request body text (will be truncated to max_body_size)
        content_type : Content-Type header value
        user_agent   : User-Agent header value
        client_ip    : Client IP address (anonymised before storage)
        config       : WAFConfig snapshot (uses defaults if None)
        ml_classifier: Optional callable for ML-based classification

    Returns:
        InspectionResult with full decision and metadata.
    """
    if config is None:
        config = WAFConfig()

    # Update rate limiter config if needed
    rate_limiter.update_limits(config.rate_limit, config.rate_window)

    event_id = str(uuid.uuid4())
    timestamp = datetime.now(timezone.utc).isoformat()
    client_id = _anonymise_ip(client_ip)

    body_size = len(body.encode("utf-8", errors="replace")) if body else 0
    safe_body = _safe_body_preview(body, config.max_body_size)

    ctx = RequestContext(
        method=method,
        path=path,
        query_string=query_string,
        body=safe_body,
        body_size=body_size,
        content_type=content_type,
        user_agent=user_agent,
        client_ip=client_ip,
        max_body_size=config.max_body_size,
    )

    # ── Run Detection Rules ───────────────────────────────────────────────────
    rule_results: List[RuleResult] = []
    rule_config_map = {
        "sqli_enabled":           check_sqli,
        "xss_enabled":            check_xss,
        "path_traversal_enabled": check_path_traversal,
        "cmdi_enabled":           check_cmdi,
        "oversize_enabled":       check_oversize,
    }

    for config_key, rule_fn in ALL_RULES:
        enabled = getattr(config, config_key, True)
        if enabled:
            result = rule_fn(ctx)
            rule_results.append(result)

    # ── Rate Limiting ─────────────────────────────────────────────────────────
    is_limited, req_count = rate_limiter.is_rate_limited(client_id)
    if is_limited:
        rule_results.append(RuleResult(
            matched=True,
            category="RATE_LIMIT_EXCEEDED",
            reason=f"Client sent {req_count} requests in {config.rate_window}s (limit: {config.rate_limit})",
            weight=45,
            rule_name="rate_limit_rule",
        ))

    # ── ML Classification (Optional) ──────────────────────────────────────────
    ml_score: Optional[float] = None
    if config.ml_enabled and ml_classifier is not None:
        try:
            ml_score, ml_label = ml_classifier(ctx)
        except Exception as e:
            logger.warning("ML classifier error: %s", e)

    # ── Score and Decide ──────────────────────────────────────────────────────
    scoring = ScoringInput(
        rule_results=rule_results,
        is_rate_limited=is_limited,
        ml_score=ml_score if config.ml_enabled else None,
    )
    risk_score = calculate_risk_score(scoring)
    severity = classify_severity(risk_score)

    any_matched = any(r.matched for r in rule_results)
    decision = decide_action(risk_score, config.waf_mode, any_matched)

    # Collect first matched rule details
    matched_rules = [r for r in rule_results if r.matched]
    threat_category = matched_rules[0].category if matched_rules else None
    detection_reason = matched_rules[0].reason if matched_rules else None
    rule_triggered = ", ".join(r.rule_name for r in matched_rules) if matched_rules else None

    result = InspectionResult(
        event_id=event_id,
        timestamp=timestamp,
        method=method,
        path=path,
        query_params=query_string or None,
        content_type=content_type or None,
        body_size=body_size,
        client_id=client_id,
        threat_category=threat_category,
        risk_score=risk_score,
        severity=severity,
        detection_reason=detection_reason,
        decision=decision,
        rule_triggered=rule_triggered,
        ml_score=ml_score,
        waf_mode=config.waf_mode,
    )

    logger.info(
        "WAF [%s] %s %s → %s (score=%d, severity=%s)",
        event_id[:8], method, path, decision, risk_score, severity
    )
    return result
