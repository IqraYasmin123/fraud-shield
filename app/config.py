"""Configurable rule thresholds, weights, and risk-level cutoffs for FraudShield."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class RuleConfig:
    """Default configuration for the FraudShield anomaly detection rule engine."""

    # High single-transaction amount rule
    high_amount_enabled: bool = True
    high_amount_threshold: float = 5000.0
    high_amount_points: int = 35

    # User historical average spike rule
    user_spike_enabled: bool = True
    user_spike_multiplier: float = 3.0
    user_spike_min_history: int = 2
    user_spike_points: int = 25

    # Rapid repeated transactions rule (rolling window)
    rapid_tx_enabled: bool = True
    rapid_window_seconds: int = 300
    rapid_tx_threshold: int = 3
    rapid_tx_points: int = 30

    # Sudden location change rule (rolling window)
    location_change_enabled: bool = True
    location_change_window_seconds: int = 3600
    location_change_points: int = 30

    # Rolling time-window cumulative volume rule
    rolling_volume_enabled: bool = True
    rolling_window_seconds: int = 86400
    rolling_volume_threshold: float = 10000.0
    rolling_volume_points: int = 30

    # Statistical Z-score anomaly rule (pure-Python statistical signal)
    zscore_enabled: bool = True
    zscore_min_history: int = 3
    zscore_threshold: float = 2.5
    zscore_points: int = 25

    # Anti-structuring / smurfing detection (multiple tx just below high_amount_threshold)
    structuring_enabled: bool = True
    structuring_window_seconds: int = 86400
    structuring_lower_ratio: float = 0.70
    structuring_min_count: int = 2
    structuring_points: int = 30

    # AML Channel hopping / layering detection
    channel_hop_enabled: bool = True
    channel_hop_window_seconds: int = 3600
    channel_hop_threshold: int = 3
    channel_hop_points: int = 25

    # AML High-risk jurisdiction watchlist
    high_risk_jurisdiction_enabled: bool = True
    high_risk_locations: tuple[str, ...] = ("Cayman Islands", "Panama", "Offshore")
    high_risk_jurisdiction_points: int = 30

    # Risk level thresholds (score is 0..100)
    medium_risk_threshold: int = 30
    high_risk_threshold: int = 60
