"""Pydantic schemas for FraudShield API requests and responses."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field, field_validator


class RiskLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class ReviewStatus(str, Enum):
    NOT_REQUIRED = "NOT_REQUIRED"
    PENDING = "PENDING"
    REVIEWED = "REVIEWED"
    CONFIRMED_SUSPICIOUS = "CONFIRMED_SUSPICIOUS"
    CLEARED = "CLEARED"


class ReviewActionStatus(str, Enum):
    REVIEWED = "REVIEWED"
    CONFIRMED_SUSPICIOUS = "CONFIRMED_SUSPICIOUS"
    CLEARED = "CLEARED"


class RecommendedAction(str, Enum):
    AUTO_APPROVE = "AUTO_APPROVE"
    QUEUE_FOR_REVIEW = "QUEUE_FOR_REVIEW"
    HOLD_AND_ESCALATE = "HOLD_AND_ESCALATE"


class DetectionCategory(str, Enum):
    NONE = "NONE"
    FRAUD = "FRAUD"
    AML = "AML"
    FRAUD_AND_AML = "FRAUD_AND_AML"


class RuleCategory(str, Enum):
    FRAUD = "FRAUD"
    AML = "AML"


class TransactionCreate(BaseModel):
    external_id: str | None = Field(
        default=None,
        min_length=1,
        max_length=128,
        description="Optional idempotency key to prevent duplicate ingestion",
    )
    user: str = Field(..., min_length=1, max_length=128, description="Unique user identifier")
    amount: float = Field(..., gt=0, le=1_000_000_000, description="Transaction monetary amount")
    timestamp: datetime = Field(..., description="ISO-8601 transaction timestamp")
    location: str | None = Field(default=None, max_length=128, description="City/country or IP region")
    channel: str | None = Field(default=None, max_length=64, description="Payment channel (web, mobile, pos, api)")

    @field_validator("user")
    @classmethod
    def strip_user(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned:
            raise ValueError("user must not be blank")
        return cleaned

    @field_validator("external_id", "location", "channel")
    @classmethod
    def normalize_optional_str(cls, v: str | None) -> str | None:
        if v is None:
            return None
        cleaned = v.strip()
        return cleaned or None

    @field_validator("timestamp")
    @classmethod
    def ensure_utc(cls, v: datetime) -> datetime:
        if v.tzinfo is None:
            return v.replace(tzinfo=timezone.utc)
        return v.astimezone(timezone.utc)


class BatchTransactionCreate(BaseModel):
    transactions: list[TransactionCreate] = Field(..., min_length=1, max_length=500)


class RuleContribution(BaseModel):
    rule_name: str
    category: RuleCategory
    triggered: bool
    points: int
    reason: str


class ScorePreviewResponse(BaseModel):
    user: str
    amount: float
    timestamp: str
    location: str | None
    channel: str | None
    risk_score: int
    risk_level: RiskLevel
    detection_category: DetectionCategory
    recommended_action: RecommendedAction
    summary: str
    flagged: bool
    triggered_rules: list[str]
    rule_contributions: list[RuleContribution]


class ReviewAuditEntry(BaseModel):
    previous_status: str
    new_status: str
    notes: str | None = None
    reviewed_by: str
    created_at: str


class TransactionResponse(BaseModel):
    id: int
    external_id: str | None = None
    user: str
    amount: float
    timestamp: str
    location: str | None
    channel: str | None
    risk_score: int
    risk_level: RiskLevel
    detection_category: DetectionCategory
    recommended_action: RecommendedAction
    summary: str
    flagged: bool
    review_status: ReviewStatus
    review_notes: str | None = None
    reviewed_at: str | None = None
    created_at: str
    triggered_rules: list[str]
    rule_contributions: list[RuleContribution]
    review_history: list[ReviewAuditEntry] = Field(default_factory=list)


class TransactionSearchResponse(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[TransactionResponse]


class ReviewUpdate(BaseModel):
    status: ReviewActionStatus
    notes: str | None = Field(default=None, max_length=500)
    reviewed_by: str = Field(default="analyst", min_length=1, max_length=64)


class RollingWindowStats(BaseModel):
    window_seconds: int
    transaction_count: int
    total_amount: float
    average_amount: float
    distinct_locations: list[str]


class UserHistoryResponse(BaseModel):
    user: str
    total_transactions: int
    lifetime_amount: float
    average_amount: float
    rolling_window: RollingWindowStats
    transactions: list[TransactionResponse]


class RuleConfigSchema(BaseModel):
    high_amount_enabled: bool = True
    high_amount_threshold: float = Field(default=5000.0, gt=0)
    high_amount_points: int = Field(default=35, ge=0, le=100)

    user_spike_enabled: bool = True
    user_spike_multiplier: float = Field(default=3.0, gt=1.0)
    user_spike_min_history: int = Field(default=2, ge=1)
    user_spike_points: int = Field(default=25, ge=0, le=100)

    rapid_tx_enabled: bool = True
    rapid_window_seconds: int = Field(default=300, ge=1)
    rapid_tx_threshold: int = Field(default=3, ge=2)
    rapid_tx_points: int = Field(default=30, ge=0, le=100)

    location_change_enabled: bool = True
    location_change_window_seconds: int = Field(default=3600, ge=1)
    location_change_points: int = Field(default=30, ge=0, le=100)

    rolling_volume_enabled: bool = True
    rolling_window_seconds: int = Field(default=86400, ge=1)
    rolling_volume_threshold: float = Field(default=10000.0, gt=0)
    rolling_volume_points: int = Field(default=30, ge=0, le=100)

    zscore_enabled: bool = True
    zscore_min_history: int = Field(default=3, ge=2)
    zscore_threshold: float = Field(default=2.5, gt=0)
    zscore_points: int = Field(default=25, ge=0, le=100)

    structuring_enabled: bool = True
    structuring_window_seconds: int = Field(default=86400, ge=1)
    structuring_lower_ratio: float = Field(default=0.70, gt=0.1, lt=1.0)
    structuring_min_count: int = Field(default=2, ge=2)
    structuring_points: int = Field(default=30, ge=0, le=100)

    channel_hop_enabled: bool = True
    channel_hop_window_seconds: int = Field(default=3600, ge=1)
    channel_hop_threshold: int = Field(default=3, ge=2)
    channel_hop_points: int = Field(default=25, ge=0, le=100)

    high_risk_jurisdiction_enabled: bool = True
    high_risk_locations: list[str] = Field(default_factory=lambda: ["Cayman Islands", "Panama", "Offshore"])
    high_risk_jurisdiction_points: int = Field(default=30, ge=0, le=100)

    medium_risk_threshold: int = Field(default=30, ge=1, le=100)
    high_risk_threshold: int = Field(default=60, ge=1, le=100)

    @field_validator("high_risk_threshold")
    @classmethod
    def validate_thresholds(cls, v: int, info) -> int:
        medium = info.data.get("medium_risk_threshold")
        if medium is not None and v <= medium:
            raise ValueError("high_risk_threshold must be greater than medium_risk_threshold")
        return v


class DatasetLoadResponse(BaseModel):
    loaded_count: int
    flagged_count: int
    high_risk_count: int
    medium_risk_count: int
    low_risk_count: int
    status: Literal["loaded"] = "loaded"


class DashboardStatsResponse(BaseModel):
    total_transactions: int
    flagged_count: int
    fraud_alerts_count: int
    aml_alerts_count: int
    high_risk_count: int
    medium_risk_count: int
    low_risk_count: int
    pending_review_count: int
    confirmed_suspicious_count: int
    cleared_count: int
    average_risk_score: float


class AuditVerifyResponse(BaseModel):
    valid: bool
    checked_entries: int
    chain_head: str | None = None
    broken_at_id: int | None = None
