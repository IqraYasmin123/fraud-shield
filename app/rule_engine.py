"""Configurable anomaly detection rule engine with rolling time-window analysis."""

from __future__ import annotations

import math
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from .config import RuleConfig
from .schemas import DetectionCategory, RecommendedAction, RiskLevel, RuleCategory


@dataclass(frozen=True)
class EvaluationResult:
    risk_score: int
    risk_level: RiskLevel
    detection_category: DetectionCategory
    recommended_action: RecommendedAction
    summary: str
    flagged: bool
    triggered_rules: list[str]
    contributions: list[dict[str, Any]]


def parse_timestamp(value: str | datetime) -> datetime:
    """Parse an ISO-8601 timestamp or normalize a datetime to UTC."""
    if isinstance(value, datetime):
        dt = value
    else:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def compute_rolling_window_stats(
    history: list[dict[str, Any]],
    *,
    reference_time: datetime,
    window_seconds: int,
) -> dict[str, Any]:
    """Summarize user transactions falling within [reference_time - window, reference_time]."""
    cutoff = reference_time - timedelta(seconds=window_seconds)
    in_window = [
        tx for tx in history if cutoff <= parse_timestamp(tx["timestamp"]) <= reference_time
    ]
    count = len(in_window)
    total = round(sum(float(tx["amount"]) for tx in in_window), 2)
    avg = round(total / count, 2) if count else 0.0
    locations = sorted({tx["location"] for tx in in_window if tx.get("location")})
    return {
        "window_seconds": window_seconds,
        "transaction_count": count,
        "total_amount": total,
        "average_amount": avg,
        "distinct_locations": locations,
    }


def evaluate_transaction(
    *,
    amount: float,
    timestamp: datetime,
    location: str | None,
    channel: str | None = None,
    history: list[dict[str, Any]],
    config: RuleConfig,
) -> EvaluationResult:
    """Evaluate a transaction against configurable rules and user history."""
    tx_time = parse_timestamp(timestamp)
    prior = [tx for tx in history if parse_timestamp(tx["timestamp"]) <= tx_time]
    contributions: list[dict[str, Any]] = []

    # 1. Unusually high single-transaction amount
    if config.high_amount_enabled:
        triggered = amount >= config.high_amount_threshold
        contributions.append(
            {
                "rule_name": "HIGH_AMOUNT",
                "category": RuleCategory.FRAUD.value,
                "triggered": triggered,
                "points": config.high_amount_points if triggered else 0,
                "reason": (
                    f"Amount {amount:.2f} meets or exceeds threshold {config.high_amount_threshold:.2f}"
                    if triggered
                    else f"Amount {amount:.2f} is below threshold {config.high_amount_threshold:.2f}"
                ),
            }
        )

    # 2. Spike relative to the user's own historical average
    if config.user_spike_enabled:
        if len(prior) >= config.user_spike_min_history:
            avg_amount = sum(float(tx["amount"]) for tx in prior) / len(prior)
            spike_cutoff = avg_amount * config.user_spike_multiplier
            triggered = avg_amount > 0 and amount >= spike_cutoff
            reason = (
                f"Amount {amount:.2f} is >= {config.user_spike_multiplier:.1f}x user avg ({avg_amount:.2f})"
                if triggered
                else f"Amount {amount:.2f} is within {config.user_spike_multiplier:.1f}x of user avg ({avg_amount:.2f})"
            )
        else:
            triggered = False
            reason = (
                f"Insufficient user history ({len(prior)}/{config.user_spike_min_history} prior transactions)"
            )
        contributions.append(
            {
                "rule_name": "USER_AMOUNT_SPIKE",
                "category": RuleCategory.FRAUD.value,
                "triggered": triggered,
                "points": config.user_spike_points if triggered else 0,
                "reason": reason,
            }
        )

    # 3. Rapid repeated transactions within rolling window
    if config.rapid_tx_enabled:
        rapid_cutoff = tx_time - timedelta(seconds=config.rapid_window_seconds)
        recent_count = sum(
            1 for tx in prior if rapid_cutoff <= parse_timestamp(tx["timestamp"]) <= tx_time
        )
        total_in_window = recent_count + 1
        triggered = total_in_window >= config.rapid_tx_threshold
        contributions.append(
            {
                "rule_name": "RAPID_REPEATED_TRANSACTIONS",
                "category": RuleCategory.FRAUD.value,
                "triggered": triggered,
                "points": config.rapid_tx_points if triggered else 0,
                "reason": (
                    f"{total_in_window} transactions within {config.rapid_window_seconds}s "
                    f"(threshold {config.rapid_tx_threshold})"
                    if triggered
                    else f"{total_in_window} transaction(s) within {config.rapid_window_seconds}s "
                    f"(below threshold {config.rapid_tx_threshold})"
                ),
            }
        )

    # 4. Sudden location change within rolling window
    if config.location_change_enabled:
        loc_cutoff = tx_time - timedelta(seconds=config.location_change_window_seconds)
        recent_with_loc = [
            tx
            for tx in prior
            if tx.get("location") and loc_cutoff <= parse_timestamp(tx["timestamp"]) <= tx_time
        ]
        if location and recent_with_loc:
            latest_tx = max(recent_with_loc, key=lambda t: parse_timestamp(t["timestamp"]))
            prev_loc = str(latest_tx["location"])
            triggered = prev_loc.lower() != location.lower()
            reason = (
                f"Location changed from '{prev_loc}' to '{location}' within {config.location_change_window_seconds}s"
                if triggered
                else f"Location '{location}' matches recent transaction location"
            )
        else:
            triggered = False
            reason = "No conflicting prior location within window"
        contributions.append(
            {
                "rule_name": "SUDDEN_LOCATION_CHANGE",
                "category": RuleCategory.FRAUD.value,
                "triggered": triggered,
                "points": config.location_change_points if triggered else 0,
                "reason": reason,
            }
        )

    # 5. Rolling time-window cumulative volume (AML)
    if config.rolling_volume_enabled:
        vol_cutoff = tx_time - timedelta(seconds=config.rolling_window_seconds)
        prior_volume = sum(
            float(tx["amount"])
            for tx in prior
            if vol_cutoff <= parse_timestamp(tx["timestamp"]) <= tx_time
        )
        projected_volume = prior_volume + amount
        triggered = projected_volume >= config.rolling_volume_threshold
        contributions.append(
            {
                "rule_name": "ROLLING_WINDOW_VOLUME",
                "category": RuleCategory.AML.value,
                "triggered": triggered,
                "points": config.rolling_volume_points if triggered else 0,
                "reason": (
                    f"Rolling {config.rolling_window_seconds}s volume {projected_volume:.2f} "
                    f"meets or exceeds {config.rolling_volume_threshold:.2f}"
                    if triggered
                    else f"Rolling {config.rolling_window_seconds}s volume {projected_volume:.2f} "
                    f"is below {config.rolling_volume_threshold:.2f}"
                ),
            }
        )

    # 6. Statistical Z-score anomaly detection against user's historical amounts
    if config.zscore_enabled:
        if len(prior) >= config.zscore_min_history:
            amounts = [float(tx["amount"]) for tx in prior]
            mean = sum(amounts) / len(amounts)
            variance = sum((x - mean) ** 2 for x in amounts) / len(amounts)
            std_dev = math.sqrt(variance)
            if std_dev > 0:
                z_score = (amount - mean) / std_dev
                triggered = z_score >= config.zscore_threshold
                reason = (
                    f"Statistical Z-score {z_score:.2f} >= {config.zscore_threshold:.2f} "
                    f"(mean {mean:.2f}, std {std_dev:.2f})"
                    if triggered
                    else f"Statistical Z-score {z_score:.2f} is within {config.zscore_threshold:.2f} "
                    f"(mean {mean:.2f}, std {std_dev:.2f})"
                )
            else:
                triggered = amount > mean and mean > 0 and (amount / mean) >= config.user_spike_multiplier
                reason = (
                    f"Zero historical variance (mean {mean:.2f}); amount {amount:.2f} deviates sharply"
                    if triggered
                    else f"Zero historical variance (mean {mean:.2f}); amount within normal range"
                )
        else:
            triggered = False
            reason = (
                f"Insufficient history for Z-score ({len(prior)}/{config.zscore_min_history} prior transactions)"
            )
        contributions.append(
            {
                "rule_name": "STATISTICAL_ZSCORE_ANOMALY",
                "category": RuleCategory.FRAUD.value,
                "triggered": triggered,
                "points": config.zscore_points if triggered else 0,
                "reason": reason,
            }
        )

    # 7. Anti-structuring / smurfing detection (AML)
    if config.structuring_enabled:
        lower_bound = config.high_amount_threshold * config.structuring_lower_ratio
        upper_bound = config.high_amount_threshold
        struct_cutoff = tx_time - timedelta(seconds=config.structuring_window_seconds)
        near_threshold_prior = [
            tx
            for tx in prior
            if struct_cutoff <= parse_timestamp(tx["timestamp"]) <= tx_time
            and lower_bound <= float(tx["amount"]) < upper_bound
        ]
        current_in_band = lower_bound <= amount < upper_bound
        band_count = len(near_threshold_prior) + (1 if current_in_band else 0)
        triggered = current_in_band and band_count >= config.structuring_min_count
        contributions.append(
            {
                "rule_name": "STRUCTURING_DETECTION",
                "category": RuleCategory.AML.value,
                "triggered": triggered,
                "points": config.structuring_points if triggered else 0,
                "reason": (
                    f"{band_count} near-threshold transactions ({lower_bound:.0f}–{upper_bound:.0f}) "
                    f"within {config.structuring_window_seconds}s"
                    if triggered
                    else f"No structuring pattern ({band_count} in {lower_bound:.0f}–{upper_bound:.0f} band)"
                ),
            }
        )

    # 8. AML Channel hopping / layering detection
    if config.channel_hop_enabled:
        hop_cutoff = tx_time - timedelta(seconds=config.channel_hop_window_seconds)
        channels = {
            str(tx["channel"]).lower()
            for tx in prior
            if tx.get("channel") and hop_cutoff <= parse_timestamp(tx["timestamp"]) <= tx_time
        }
        if channel:
            channels.add(channel.lower())
        triggered = len(channels) >= config.channel_hop_threshold
        contributions.append(
            {
                "rule_name": "CHANNEL_HOPPING",
                "category": RuleCategory.AML.value,
                "triggered": triggered,
                "points": config.channel_hop_points if triggered else 0,
                "reason": (
                    f"Used {len(channels)} distinct channels ({', '.join(sorted(channels))}) "
                    f"within {config.channel_hop_window_seconds}s"
                    if triggered
                    else f"{len(channels)} distinct channel(s) within {config.channel_hop_window_seconds}s"
                ),
            }
        )

    # 9. AML High-risk jurisdiction watchlist
    if config.high_risk_jurisdiction_enabled:
        watchlist = {loc.strip().lower() for loc in config.high_risk_locations if loc.strip()}
        triggered = bool(location and location.strip().lower() in watchlist)
        contributions.append(
            {
                "rule_name": "HIGH_RISK_JURISDICTION",
                "category": RuleCategory.AML.value,
                "triggered": triggered,
                "points": config.high_risk_jurisdiction_points if triggered else 0,
                "reason": (
                    f"Location '{location}' is on the high-risk AML jurisdiction watchlist"
                    if triggered
                    else "Location is not on the high-risk AML watchlist"
                ),
            }
        )

    raw_score = sum(c["points"] for c in contributions)
    risk_score = min(100, raw_score)

    if risk_score >= config.high_risk_threshold:
        risk_level = RiskLevel.HIGH
        recommended_action = RecommendedAction.HOLD_AND_ESCALATE
    elif risk_score >= config.medium_risk_threshold:
        risk_level = RiskLevel.MEDIUM
        recommended_action = RecommendedAction.QUEUE_FOR_REVIEW
    else:
        risk_level = RiskLevel.LOW
        recommended_action = RecommendedAction.AUTO_APPROVE

    flagged = risk_level in (RiskLevel.MEDIUM, RiskLevel.HIGH)
    triggered_items = [c for c in contributions if c["triggered"]]
    triggered_rules = [c["rule_name"] for c in triggered_items]
    has_fraud = any(c["category"] == RuleCategory.FRAUD.value for c in triggered_items)
    has_aml = any(c["category"] == RuleCategory.AML.value for c in triggered_items)

    if has_fraud and has_aml:
        detection_category = DetectionCategory.FRAUD_AND_AML
    elif has_aml:
        detection_category = DetectionCategory.AML
    elif has_fraud:
        detection_category = DetectionCategory.FRAUD
    else:
        detection_category = DetectionCategory.NONE

    if triggered_rules:
        summary = f"{risk_level.value} risk ({risk_score}/100): triggered {', '.join(triggered_rules)}"
    else:
        summary = f"{risk_level.value} risk ({risk_score}/100): no anomaly rules triggered"

    return EvaluationResult(
        risk_score=risk_score,
        risk_level=risk_level,
        detection_category=detection_category,
        recommended_action=recommended_action,
        summary=summary,
        flagged=flagged,
        triggered_rules=triggered_rules,
        contributions=contributions,
    )
