"""Automated test suite for FraudShield Transaction Anomaly Detection Engine."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.main import create_app

AUTH_HEADERS = {"X-API-Key": "fraudshield-dev-key"}


@pytest.fixture()
def client(tmp_path: Path) -> TestClient:
    db_file = tmp_path / "test_fraudshield.db"
    app = create_app(db_path=db_file)
    return TestClient(app)


def test_health_check(client: TestClient) -> None:
    res = client.get("/health")
    assert res.status_code == 200
    assert res.json() == {"status": "ok", "service": "fraudshield"}


def test_low_risk_transaction_ingestion_and_history(client: TestClient) -> None:
    res = client.post(
        "/transactions",
        json={
            "user": "user_low",
            "amount": 50.0,
            "timestamp": "2026-12-01T10:00:00Z",
            "location": "Lahore",
            "channel": "mobile",
        },
    )
    assert res.status_code == 201
    body = res.json()
    assert body["risk_score"] == 0
    assert body["risk_level"] == "LOW"
    assert body["flagged"] is False
    assert body["review_status"] == "NOT_REQUIRED"
    assert len(body["rule_contributions"]) == 9

    hist = client.get("/users/user_low/history")
    assert hist.status_code == 200
    h = hist.json()
    assert h["total_transactions"] == 1
    assert h["lifetime_amount"] == 50.0
    assert h["rolling_window"]["transaction_count"] == 1


def test_high_amount_and_user_spike_and_location_change(client: TestClient) -> None:
    # Build baseline history
    for idx, ts in enumerate(["2026-12-01T09:00:00Z", "2026-12-01T11:00:00Z"], start=1):
        r = client.post(
            "/transactions",
            json={
                "user": "alice",
                "amount": 50.0 * idx,
                "timestamp": ts,
                "location": "Lahore",
                "channel": "web",
            },
        )
        assert r.status_code == 201
        assert r.json()["risk_level"] == "LOW"

    # Anomalous transaction: high amount + spike + sudden location change
    anomaly = client.post(
        "/transactions",
        json={
            "user": "alice",
            "amount": 6000.0,
            "timestamp": "2026-12-01T11:20:00Z",
            "location": "London",
            "channel": "web",
        },
    )
    assert anomaly.status_code == 201
    data = anomaly.json()
    assert data["risk_level"] == "HIGH"
    assert data["flagged"] is True
    assert data["review_status"] == "PENDING"
    assert data["risk_score"] >= 60

    triggered_rules = {
        c["rule_name"] for c in data["rule_contributions"] if c["triggered"]
    }
    assert {"HIGH_AMOUNT", "USER_AMOUNT_SPIKE", "SUDDEN_LOCATION_CHANGE"} <= triggered_rules


def test_rapid_repeated_transactions_rule(client: TestClient) -> None:
    timestamps = [
        "2026-12-02T10:00:00Z",
        "2026-12-02T10:01:00Z",
        "2026-12-02T10:02:00Z",
    ]
    responses = []
    for ts in timestamps:
        res = client.post(
            "/transactions",
            json={
                "user": "bob",
                "amount": 25.0,
                "timestamp": ts,
                "location": "Karachi",
                "channel": "mobile",
            },
        )
        assert res.status_code == 201
        responses.append(res.json())

    third = responses[-1]
    assert third["risk_level"] == "MEDIUM"
    assert third["flagged"] is True
    rapid_rule = next(
        c for c in third["rule_contributions"] if c["rule_name"] == "RAPID_REPEATED_TRANSACTIONS"
    )
    assert rapid_rule["triggered"] is True
    assert rapid_rule["points"] == 30


def test_rolling_window_volume_rule(client: TestClient) -> None:
    res1 = client.post(
        "/transactions",
        json={
            "user": "carol",
            "amount": 4500.0,
            "timestamp": "2026-12-03T08:00:00Z",
            "location": "Islamabad",
            "channel": "web",
        },
    )
    assert res1.status_code == 201

    res2 = client.post(
        "/transactions",
        json={
            "user": "carol",
            "amount": 4500.0,
            "timestamp": "2026-12-03T12:00:00Z",
            "location": "Islamabad",
            "channel": "web",
        },
    )
    assert res2.status_code == 201

    # 3rd transaction pushes 24h rolling volume to 11,500 >= 10,000
    res3 = client.post(
        "/transactions",
        json={
            "user": "carol",
            "amount": 2500.0,
            "timestamp": "2026-12-03T16:00:00Z",
            "location": "Islamabad",
            "channel": "api",
        },
    )
    assert res3.status_code == 201
    vol_rule = next(
        c for c in res3.json()["rule_contributions"] if c["rule_name"] == "ROLLING_WINDOW_VOLUME"
    )
    assert vol_rule["triggered"] is True


def test_dry_run_score_does_not_persist(client: TestClient) -> None:
    res = client.post(
        "/transactions/score",
        json={
            "user": "dry_user",
            "amount": 7500.0,
            "timestamp": "2026-12-05T10:00:00Z",
            "location": "Lahore",
            "channel": "web",
        },
    )
    assert res.status_code == 200
    assert res.json()["risk_level"] == "MEDIUM"

    search = client.get("/transactions", params={"user": "dry_user"})
    assert search.status_code == 200
    assert search.json()["total"] == 0


def test_review_workflow_transitions(client: TestClient) -> None:
    low = client.post(
        "/transactions",
        json={
            "user": "reviewer_test",
            "amount": 20.0,
            "timestamp": "2026-12-01T10:00:00Z",
        },
    ).json()
    # Unflagged transactions cannot be reviewed
    bad_review = client.patch(
        f"/transactions/{low['id']}/review",
        json={"status": "CLEARED"},
        headers=AUTH_HEADERS,
    )
    assert bad_review.status_code == 400

    high = client.post(
        "/transactions",
        json={
            "user": "reviewer_test",
            "amount": 9000.0,
            "timestamp": "2026-12-01T10:05:00Z",
        },
    ).json()
    assert high["flagged"] is True
    assert high["recommended_action"] in ("QUEUE_FOR_REVIEW", "HOLD_AND_ESCALATE")

    for target_status in ("REVIEWED", "CONFIRMED_SUSPICIOUS", "CLEARED"):
        resp = client.patch(
            f"/transactions/{high['id']}/review",
            json={"status": target_status, "notes": f"Marked {target_status}", "reviewed_by": "qa_lead"},
            headers=AUTH_HEADERS,
        )
        assert resp.status_code == 200
        assert resp.json()["review_status"] == target_status
        assert resp.json()["reviewed_at"] is not None

    final_tx = client.get(f"/transactions/{high['id']}").json()
    assert len(final_tx["review_history"]) == 3
    assert final_tx["review_history"][-1]["reviewed_by"] == "qa_lead"


def test_configurable_rules_and_search(client: TestClient) -> None:
    cfg = client.get("/rules").json()
    cfg["high_amount_threshold"] = 100.0
    cfg["high_amount_points"] = 40
    updated = client.put("/rules", json=cfg, headers=AUTH_HEADERS)
    assert updated.status_code == 200
    assert updated.json()["high_amount_threshold"] == 100.0

    tx = client.post(
        "/transactions",
        json={
            "user": "config_user",
            "amount": 150.0,
            "timestamp": "2026-12-06T12:00:00Z",
            "location": "Lahore",
            "channel": "pos",
        },
    ).json()
    assert tx["risk_score"] == 40
    assert tx["risk_level"] == "MEDIUM"

    search = client.get(
        "/transactions",
        params={"risk_level": "MEDIUM", "channel": "pos", "min_score": 30},
    )
    assert search.status_code == 200
    assert search.json()["total"] == 1


def test_load_sample_dataset(client: TestClient) -> None:
    res = client.post("/dataset/load", headers=AUTH_HEADERS)
    assert res.status_code == 201
    summary = res.json()
    assert summary["loaded_count"] == 15
    assert summary["flagged_count"] >= 5
    assert summary["high_risk_count"] >= 2

    # Reloading sample dataset must be idempotent (no duplicate rows)
    res2 = client.post("/dataset/load", headers=AUTH_HEADERS)
    assert res2.status_code == 201
    stats = client.get("/stats").json()
    assert stats["total_transactions"] == 15
    assert stats["aml_alerts_count"] >= 2

    aml_only = client.get("/transactions", params={"detection_category": "AML"})
    assert aml_only.status_code == 200
    assert aml_only.json()["total"] >= 2


def test_api_key_auth_security_headers_and_idempotency(client: TestClient) -> None:
    # Protected endpoints reject missing/invalid API key
    unauth = client.put("/rules", json=client.get("/rules").json())
    assert unauth.status_code == 401

    bad_key = client.post("/dataset/load", headers={"X-API-Key": "wrong-key"})
    assert bad_key.status_code == 401

    # Security headers present on responses
    health = client.get("/health")
    assert health.headers["x-content-type-options"] == "nosniff"
    assert health.headers["x-frame-options"] == "DENY"
    assert health.headers["referrer-policy"] == "no-referrer"

    # Idempotency via external_id
    payload = {
        "external_id": "tx-idem-001",
        "user": "idem_user",
        "amount": 120.0,
        "timestamp": "2026-12-07T10:00:00Z",
        "location": "Lahore",
        "channel": "web",
    }
    first = client.post("/transactions", json=payload)
    second = client.post("/transactions", json=payload)
    assert first.status_code == 201
    assert second.status_code == 201
    assert first.json()["id"] == second.json()["id"]


def test_statistical_zscore_anomaly_and_dashboard_endpoints(client: TestClient) -> None:
    # Build 4 normal transactions with natural variance for Z-score baseline
    for idx, amt in enumerate([40.0, 50.0, 45.0, 55.0], start=1):
        r = client.post(
            "/transactions",
            json={
                "user": "z_user",
                "amount": amt,
                "timestamp": f"2026-12-01T0{idx}:00:00Z",
                "location": "Lahore",
                "channel": "web",
            },
        )
        assert r.status_code == 201

    spike = client.post(
        "/transactions",
        json={
            "user": "z_user",
            "amount": 500.0,
            "timestamp": "2026-12-01T08:00:00Z",
            "location": "Lahore",
            "channel": "web",
        },
    )
    assert spike.status_code == 201
    z_rule = next(
        c for c in spike.json()["rule_contributions"] if c["rule_name"] == "STATISTICAL_ZSCORE_ANOMALY"
    )
    assert z_rule["triggered"] is True

    stats = client.get("/stats")
    assert stats.status_code == 200
    assert stats.json()["total_transactions"] == 5
    assert stats.json()["flagged_count"] == 1

    ui = client.get("/")
    assert ui.status_code == 200
    assert "FraudShield — Transaction &amp; AML Anomaly Detection" in ui.text
    assert "content-security-policy" in ui.headers

    css = client.get("/static/styles.css")
    js = client.get("/static/app.js")
    assert css.status_code == 200
    assert js.status_code == 200


def test_structuring_detection_and_audit_chain_verification(client: TestClient) -> None:
    # Two transactions in the 70%-99.9% band of 5000 (3500..4999) trigger STRUCTURING_DETECTION
    t1 = client.post(
        "/transactions",
        json={
            "user": "smurf_user",
            "amount": 4200.0,
            "timestamp": "2026-12-08T10:00:00Z",
            "location": "Lahore",
            "channel": "web",
        },
    )
    assert t1.status_code == 201

    t2 = client.post(
        "/transactions",
        json={
            "user": "smurf_user",
            "amount": 4300.0,
            "timestamp": "2026-12-08T12:00:00Z",
            "location": "Lahore",
            "channel": "web",
        },
    )
    assert t2.status_code == 201
    tx2 = t2.json()
    assert "STRUCTURING_DETECTION" in tx2["triggered_rules"]
    assert tx2["flagged"] is True

    # Review creates a SHA-256 chained audit entry
    rev = client.patch(
        f"/transactions/{tx2['id']}/review",
        json={"status": "CONFIRMED_SUSPICIOUS", "notes": "Structuring pattern"},
        headers=AUTH_HEADERS,
    )
    assert rev.status_code == 200

    audit = client.get("/audit/verify")
    assert audit.status_code == 200
    assert audit.json()["valid"] is True
    assert audit.json()["checked_entries"] == 1
    assert audit.json()["chain_head"] is not None


def test_rate_limiter_enforces_429(tmp_path: Path) -> None:
    limited_app = create_app(db_path=tmp_path / "limited.db", rate_limit_per_minute=2)
    limited_client = TestClient(limited_app)
    payload = {
        "user": "rate_user",
        "amount": 10.0,
        "timestamp": "2026-12-09T09:00:00Z",
    }
    assert limited_client.post("/transactions/score", json=payload).status_code == 200
    assert limited_client.post("/transactions/score", json=payload).status_code == 200
    blocked = limited_client.post("/transactions/score", json=payload)
    assert blocked.status_code == 429
    assert "retry-after" in blocked.headers


def test_aml_channel_hopping_and_high_risk_jurisdiction(client: TestClient) -> None:
    channels = ["pos", "web", "api"]
    last_resp = None
    for idx, ch in enumerate(channels):
        r = client.post(
            "/transactions",
            json={
                "user": "launder_user",
                "amount": 500.0,
                "timestamp": f"2026-12-09T10:{idx * 15:02d}:00Z",
                "location": "Panama",
                "channel": ch,
            },
        )
        assert r.status_code == 201
        last_resp = r.json()

    assert last_resp is not None
    assert "CHANNEL_HOPPING" in last_resp["triggered_rules"]
    assert "HIGH_RISK_JURISDICTION" in last_resp["triggered_rules"]
    assert last_resp["detection_category"] == "AML"
    assert last_resp["flagged"] is True
