"""
firewall/scorer.py — Risk score and severity classification.

Combines rule weights and (optional) ML score into a final 0–100 risk score.
The formula is transparent and documented here.
"""
from dataclasses import dataclass, field
from typing import List, Optional
from app.firewall.rules import RuleResult


@dataclass
class ScoringInput:
    rule_results: List[RuleResult]
    is_rate_limited: bool = False
    ml_score: Optional[float] = None   # 0.0–1.0 probability of threat (if ML enabled)
    ml_weight: float = 0.3             # How much ML score contributes (30%)


def calculate_risk_score(inp: ScoringInput) -> int:
    """
    Calculate a 0–100 risk score.

    Formula:
      1. Start with the highest rule weight from matched rules (0–100 scale).
      2. Add +20 if rate-limited (capped at 100).
      3. Optionally blend with ML score:
         final = rule_score * (1 - ml_weight) + ml_score_scaled * ml_weight

    The rule weight already encodes the severity of each attack class
    (e.g., SQLi = 80, CmdI = 65, oversize = 50).
    """
    # Step 1: highest rule weight
    matched = [r for r in inp.rule_results if r.matched]
    rule_score = max((r.weight for r in matched), default=0)

    # Step 2: rate limiting penalty
    if inp.is_rate_limited:
        rule_score = min(rule_score + 20, 100)

    # Step 3: blend with ML score
    if inp.ml_score is not None:
        ml_scaled = inp.ml_score * 100
        rule_score = int(
            rule_score * (1 - inp.ml_weight) + ml_scaled * inp.ml_weight
        )

    return min(max(rule_score, 0), 100)


def classify_severity(risk_score: int) -> str:
    """Map a numeric risk score to a severity label."""
    if risk_score >= 70:
        return "high"
    elif risk_score >= 40:
        return "medium"
    else:
        return "low"


def decide_action(
    risk_score: int,
    waf_mode: str,
    any_rule_matched: bool,
) -> str:
    """
    Determine the WAF decision.

    In 'monitor' mode  : always ALLOW (but log events).
    In 'blocking' mode : BLOCK if score ≥ 70, FLAG if score ≥ 40, else ALLOW.
    """
    if waf_mode == "monitor":
        if risk_score >= 70:
            return "FLAG"   # Still flag so the dashboard shows it
        elif risk_score >= 40:
            return "FLAG"
        return "ALLOW"

    # blocking mode
    if risk_score >= 70:
        return "BLOCK"
    elif risk_score >= 40:
        return "FLAG"
    return "ALLOW"
