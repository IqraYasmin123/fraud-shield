"""FastAPI application for FraudShield Transaction Anomaly Detection Engine."""

from __future__ import annotations

import hmac
import json
import os
from dataclasses import asdict
from datetime import datetime
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Security, status
from fastapi.responses import HTMLResponse, Response
from fastapi.security import APIKeyHeader
from fastapi.staticfiles import StaticFiles

from .config import RuleConfig
from .database import DEFAULT_DB_PATH, Database
from .rate_limiter import SlidingWindowRateLimiter
from .rule_engine import compute_rolling_window_stats, evaluate_transaction, parse_timestamp
from .schemas import (
    AuditVerifyResponse,
    BatchTransactionCreate,
    DashboardStatsResponse,
    DatasetLoadResponse,
    DetectionCategory,
    ReviewStatus,
    ReviewUpdate,
    RiskLevel,
    RollingWindowStats,
    RuleConfigSchema,
    ScorePreviewResponse,
    TransactionCreate,
    TransactionResponse,
    TransactionSearchResponse,
    UserHistoryResponse,
)

SAMPLE_DATASET_PATH = Path(__file__).resolve().parent.parent / "data" / "sample_transactions.json"
STATIC_DIR = Path(__file__).resolve().parent / "static"
DASHBOARD_HTML_PATH = STATIC_DIR / "index.html"
API_KEY_HEADER = APIKeyHeader(name="X-API-Key", auto_error=False)


def _ingest_single(db: Database, payload: TransactionCreate) -> dict[str, Any]:
    if payload.external_id is not None:
        existing = db.get_transaction_by_external_id(payload.external_id)
        if existing is not None:
            return existing

    config = db.get_rule_config()
    history = db.get_user_transactions(payload.user)
    result = evaluate_transaction(
        amount=payload.amount,
        timestamp=payload.timestamp,
        location=payload.location,
        channel=payload.channel,
        history=history,
        config=config,
    )
    review_status = ReviewStatus.PENDING.value if result.flagged else ReviewStatus.NOT_REQUIRED.value
    return db.insert_transaction(
        external_id=payload.external_id,
        user=payload.user,
        amount=payload.amount,
        timestamp=payload.timestamp.isoformat(),
        location=payload.location,
        channel=payload.channel,
        risk_score=result.risk_score,
        risk_level=result.risk_level.value,
        detection_category=result.detection_category.value,
        recommended_action=result.recommended_action.value,
        summary=result.summary,
        flagged=result.flagged,
        review_status=review_status,
        contributions=result.contributions,
    )


def create_app(
    db_path: str | Path = DEFAULT_DB_PATH,
    api_key: str | None = None,
    rate_limit_per_minute: int = 120,
) -> FastAPI:
    """Create and configure a FraudShield FastAPI application instance."""
    db = Database(db_path)
    expected_api_key = api_key or os.getenv("FRAUDSHIELD_API_KEY", "fraudshield-dev-key")
    limiter = SlidingWindowRateLimiter(max_requests=rate_limit_per_minute, window_seconds=60)

    def require_api_key(provided_key: str | None = Security(API_KEY_HEADER)) -> str:
        if not provided_key or not hmac.compare_digest(provided_key, expected_api_key):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing or invalid X-API-Key header",
            )
        return provided_key

    def enforce_rate_limit(request: Request) -> None:
        client_ip = request.client.host if request.client else "unknown"
        allowed, retry_after = limiter.check(client_ip)
        if not allowed:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Rate limit exceeded; please retry shortly",
                headers={"Retry-After": str(retry_after)},
            )

    application = FastAPI(
        title="FraudShield — Transaction Anomaly Detection Engine",
        description=(
            "Prototype backend service that evaluates payment transactions against "
            "configurable anomaly detection rules, computes risk scores with rule-level "
            "explanations, performs rolling time-window analysis, and manages analyst review workflows."
        ),
        version="1.2.0",
        docs_url="/docs",
        redoc_url="/redoc",
        openapi_url="/openapi.json",
    )

    if STATIC_DIR.exists():
        application.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @application.middleware("http")
    async def add_security_headers(request: Request, call_next) -> Response:
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        if not request.url.path.startswith(("/docs", "/redoc")):
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:"
            )
        return response

    @application.get("/", response_class=HTMLResponse, include_in_schema=False)
    def serve_dashboard() -> HTMLResponse:
        if not DASHBOARD_HTML_PATH.exists():
            raise HTTPException(status_code=404, detail="Dashboard UI not found")
        return HTMLResponse(content=DASHBOARD_HTML_PATH.read_text(encoding="utf-8"))

    @application.get("/health", tags=["System"])
    def health_check() -> dict[str, str]:
        return {"status": "ok", "service": "fraudshield"}

    @application.get(
        "/stats",
        response_model=DashboardStatsResponse,
        tags=["System"],
        summary="Get summary KPIs for the FraudShield investigation dashboard",
    )
    def get_dashboard_stats() -> dict[str, Any]:
        return db.get_dashboard_stats()

    @application.get(
        "/audit/verify",
        response_model=AuditVerifyResponse,
        tags=["System"],
        summary="Verify cryptographic SHA-256 integrity of the review audit log",
    )
    def verify_audit_log() -> dict[str, Any]:
        return db.verify_audit_chain()

    @application.post(
        "/transactions",
        response_model=TransactionResponse,
        status_code=status.HTTP_201_CREATED,
        tags=["Transactions"],
        summary="Submit and score a transaction (idempotent when external_id is provided)",
        dependencies=[Depends(enforce_rate_limit)],
    )
    def submit_transaction(payload: TransactionCreate) -> dict[str, Any]:
        return _ingest_single(db, payload)

    @application.post(
        "/transactions/batch",
        response_model=list[TransactionResponse],
        status_code=status.HTTP_201_CREATED,
        tags=["Transactions"],
        summary="Submit and score a batch of transactions",
        dependencies=[Depends(enforce_rate_limit)],
    )
    def submit_transaction_batch(payload: BatchTransactionCreate) -> list[dict[str, Any]]:
        ordered = sorted(payload.transactions, key=lambda t: t.timestamp)
        return [_ingest_single(db, item) for item in ordered]

    @application.post(
        "/transactions/score",
        response_model=ScorePreviewResponse,
        tags=["Transactions"],
        summary="Score a transaction against user history without persisting",
        dependencies=[Depends(enforce_rate_limit)],
    )
    def score_transaction(payload: TransactionCreate) -> dict[str, Any]:
        config = db.get_rule_config()
        history = db.get_user_transactions(payload.user)
        result = evaluate_transaction(
            amount=payload.amount,
            timestamp=payload.timestamp,
            location=payload.location,
            channel=payload.channel,
            history=history,
            config=config,
        )
        return {
            "user": payload.user,
            "amount": payload.amount,
            "timestamp": payload.timestamp.isoformat(),
            "location": payload.location,
            "channel": payload.channel,
            "risk_score": result.risk_score,
            "risk_level": result.risk_level,
            "detection_category": result.detection_category,
            "recommended_action": result.recommended_action,
            "summary": result.summary,
            "flagged": result.flagged,
            "triggered_rules": result.triggered_rules,
            "rule_contributions": result.contributions,
        }

    @application.get(
        "/transactions",
        response_model=TransactionSearchResponse,
        tags=["Transactions"],
        summary="Search and filter persisted transactions",
    )
    def search_transactions(
        user: str | None = Query(default=None),
        risk_level: RiskLevel | None = Query(default=None),
        detection_category: DetectionCategory | None = Query(default=None),
        review_status: ReviewStatus | None = Query(default=None),
        flagged: bool | None = Query(default=None),
        min_score: int | None = Query(default=None, ge=0, le=100),
        max_score: int | None = Query(default=None, ge=0, le=100),
        start_time: datetime | None = Query(default=None),
        end_time: datetime | None = Query(default=None),
        location: str | None = Query(default=None),
        channel: str | None = Query(default=None),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> dict[str, Any]:
        items, total = db.search_transactions(
            user=user,
            risk_level=risk_level.value if risk_level else None,
            detection_category=detection_category.value if detection_category else None,
            review_status=review_status.value if review_status else None,
            flagged=flagged,
            min_score=min_score,
            max_score=max_score,
            start_time=parse_timestamp(start_time).isoformat() if start_time else None,
            end_time=parse_timestamp(end_time).isoformat() if end_time else None,
            location=location,
            channel=channel,
            limit=limit,
            offset=offset,
        )
        return {"total": total, "limit": limit, "offset": offset, "items": items}

    @application.get(
        "/transactions/{tx_id}",
        response_model=TransactionResponse,
        tags=["Transactions"],
        summary="Get a transaction and its rule score breakdown",
    )
    def get_transaction(tx_id: int) -> dict[str, Any]:
        tx = db.get_transaction(tx_id)
        if tx is None:
            raise HTTPException(status_code=404, detail=f"Transaction {tx_id} not found")
        return tx

    @application.patch(
        "/transactions/{tx_id}/review",
        response_model=TransactionResponse,
        tags=["Review Workflow"],
        summary="Mark a flagged transaction as REVIEWED, CONFIRMED_SUSPICIOUS, or CLEARED",
        dependencies=[Depends(require_api_key)],
    )
    def review_transaction(tx_id: int, payload: ReviewUpdate) -> dict[str, Any]:
        tx = db.get_transaction(tx_id)
        if tx is None:
            raise HTTPException(status_code=404, detail=f"Transaction {tx_id} not found")
        if not tx["flagged"]:
            raise HTTPException(
                status_code=400,
                detail="Only flagged transactions (MEDIUM or HIGH risk) can be reviewed",
            )
        updated = db.update_review(
            tx_id,
            review_status=payload.status.value,
            review_notes=payload.notes,
            reviewed_by=payload.reviewed_by,
        )
        assert updated is not None
        return updated

    @application.get(
        "/users/{user}/history",
        response_model=UserHistoryResponse,
        tags=["Users"],
        summary="Get transaction history and rolling time-window summary for a user",
    )
    def get_user_history(
        user: str,
        window_seconds: int | None = Query(default=None, ge=1),
    ) -> dict[str, Any]:
        config = db.get_rule_config()
        effective_window = window_seconds or config.rolling_window_seconds
        lifetime = db.get_user_lifetime_summary(user)
        if lifetime["total_transactions"] == 0:
            raise HTTPException(status_code=404, detail=f"No transactions found for user '{user}'")

        all_user_txs = db.get_user_transactions(user)
        latest_time = max(parse_timestamp(t["timestamp"]) for t in all_user_txs)
        rolling = compute_rolling_window_stats(
            all_user_txs,
            reference_time=latest_time,
            window_seconds=effective_window,
        )
        recent_txs, _ = db.search_transactions(user=user, limit=200, offset=0)

        return {
            "user": user,
            "total_transactions": lifetime["total_transactions"],
            "lifetime_amount": lifetime["lifetime_amount"],
            "average_amount": lifetime["average_amount"],
            "rolling_window": RollingWindowStats(**rolling),
            "transactions": recent_txs,
        }

    @application.get(
        "/rules",
        response_model=RuleConfigSchema,
        tags=["Rules"],
        summary="Get current configurable rule thresholds and weights",
    )
    def get_rules() -> dict[str, Any]:
        data = asdict(db.get_rule_config())
        data["high_risk_locations"] = list(data["high_risk_locations"])
        return data

    @application.put(
        "/rules",
        response_model=RuleConfigSchema,
        tags=["Rules"],
        summary="Update configurable rule thresholds and weights",
        dependencies=[Depends(require_api_key)],
    )
    def update_rules(payload: RuleConfigSchema) -> dict[str, Any]:
        raw = payload.model_dump()
        raw["high_risk_locations"] = tuple(raw["high_risk_locations"])
        saved = db.save_rule_config(RuleConfig(**raw))
        out = asdict(saved)
        out["high_risk_locations"] = list(out["high_risk_locations"])
        return out

    @application.post(
        "/dataset/load",
        response_model=DatasetLoadResponse,
        status_code=status.HTTP_201_CREATED,
        tags=["Dataset"],
        summary="Idempotently load and score the supplied sample transaction dataset",
        dependencies=[Depends(require_api_key)],
    )
    def load_sample_dataset() -> dict[str, Any]:
        if not SAMPLE_DATASET_PATH.exists():
            raise HTTPException(status_code=404, detail="Sample dataset file not found")
        raw_items = json.loads(SAMPLE_DATASET_PATH.read_text(encoding="utf-8"))
        parsed = sorted(
            (
                TransactionCreate(external_id=f"sample-{idx:03d}", **item)
                for idx, item in enumerate(raw_items, start=1)
            ),
            key=lambda t: t.timestamp,
        )
        results = [_ingest_single(db, item) for item in parsed]
        return {
            "loaded_count": len(results),
            "flagged_count": sum(1 for r in results if r["flagged"]),
            "high_risk_count": sum(1 for r in results if r["risk_level"] == RiskLevel.HIGH.value),
            "medium_risk_count": sum(1 for r in results if r["risk_level"] == RiskLevel.MEDIUM.value),
            "low_risk_count": sum(1 for r in results if r["risk_level"] == RiskLevel.LOW.value),
            "status": "loaded",
        }

    return application


app = create_app()
