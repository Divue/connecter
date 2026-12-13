import hashlib
import hmac
import json
from unittest.mock import patch

import httpx
import pytest
from fastapi.testclient import TestClient

from connectors.dograh.client import sync_calls
from connectors.dograh.normalizer import normalize_dograh_call
from core.database import get_all_calls
from main import app

_TEST_SECRET = "dograh_test_secret_123"


def _sign_hmac(raw_body: bytes, secret: str = _TEST_SECRET, prefix: str = "") -> str:
    digest = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    return f"{prefix}{digest}"


def test_dograh_security_and_auth(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("DOGRAH_WEBHOOK_SECRET", _TEST_SECRET)
    payload = {"workflow_run_id": "dg_auth_1", "status": "completed"}
    raw_body = json.dumps(payload).encode("utf-8")

    with TestClient(app) as client:
        # Missing auth -> 401
        assert client.post("/webhooks/dograh", content=raw_body).status_code == 401

        # Tampered body -> 401
        sig = _sign_hmac(raw_body)
        assert (
            client.post(
                "/webhooks/dograh",
                content=b'{"workflow_run_id":"tampered"}',
                headers={"X-Dograh-Signature": sig},
            ).status_code
            == 401
        )

        # Wrong secret -> 401
        assert (
            client.post(
                "/webhooks/dograh",
                content=raw_body,
                headers={"X-Dograh-Signature": _sign_hmac(raw_body, "wrong_secret")},
            ).status_code
            == 401
        )

        # Valid HMAC with sha256= prefix -> 204
        assert (
            client.post(
                "/webhooks/dograh",
                content=raw_body,
                headers={"X-Dograh-Signature": _sign_hmac(raw_body, prefix="sha256=")},
            ).status_code
            == 204
        )

        # Valid X-Webhook-Secret -> 204
        assert (
            client.post(
                "/webhooks/dograh",
                content=raw_body,
                headers={"X-Webhook-Secret": _TEST_SECRET},
            ).status_code
            == 204
        )

        # Valid X-API-Key -> 204
        assert (
            client.post(
                "/webhooks/dograh",
                content=raw_body,
                headers={"X-API-Key": _TEST_SECRET},
            ).status_code
            == 204
        )

        # Valid Bearer -> 204
        assert (
            client.post(
                "/webhooks/dograh",
                content=raw_body,
                headers={"Authorization": f"Bearer {_TEST_SECRET}"},
            ).status_code
            == 204
        )

        # Whitespace secret in env -> fail-closed 401
        monkeypatch.setenv("DOGRAH_WEBHOOK_SECRET", "   ")
        assert (
            client.post(
                "/webhooks/dograh",
                content=raw_body,
                headers={"X-Webhook-Secret": "   "},
            ).status_code
            == 401
        )


def test_dograh_invalid_json_and_sparse_payload(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("DOGRAH_WEBHOOK_SECRET", _TEST_SECRET)
    with TestClient(app) as client:
        bad_raw = b"{not valid json"
        assert (
            client.post(
                "/webhooks/dograh",
                content=bad_raw,
                headers={"X-Dograh-Signature": _sign_hmac(bad_raw)},
            ).status_code
            == 400
        )

        list_raw = b"[1, 2, 3]"
        assert (
            client.post(
                "/webhooks/dograh",
                content=list_raw,
                headers={"X-Dograh-Signature": _sign_hmac(list_raw)},
            ).status_code
            == 400
        )

        sparse_raw = json.dumps({"event": "workflow_run.started", "workflow_run_id": "dg_sparse_1"}).encode()
        resp = client.post(
            "/webhooks/dograh",
            content=sparse_raw,
            headers={"X-Dograh-Signature": _sign_hmac(sparse_raw)},
        )
        assert resp.status_code == 204

    calls = [c for c in get_all_calls() if c["platform"] == "dograh" and c["external_id"] == "dg_sparse_1"]
    assert len(calls) == 1
    assert calls[0]["status"] == "in_progress"
    assert calls[0]["summary"] is None
    assert calls[0]["recording_url"] is None


def test_dograh_webhook_node_payload_duration_zero_and_safe_url(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("DOGRAH_WEBHOOK_SECRET", _TEST_SECRET)
    payload = {
        "event": "workflow_run.completed",
        "event_id": "dg_evt_node_1",
        "workflow_run_id": "dg_node_100",
        "status": "succeeded",
        "started_at": "2026-12-10T10:00:00Z",
        "ended_at": "2026-12-10T10:01:05Z",
        "recording_url": "https://cdn.dograh.com/rec/dg_node_100.mp3",
        "transcript_url": "https://cdn.dograh.com/tx/dg_node_100.json",
        "summary": "Customer verified appointment.",
        "initial_context": {"campaign": "renewal"},
        "gathered_context": {"confirmed": True},
        "cost_info": {"call_duration_seconds": 65.5, "total_cost_usd": 0.03},
        "messages": [
            {"role": "assistant", "content": "Hello!"},
            {"role": "user", "content": "Confirming my appointment."},
        ],
    }
    raw_body = json.dumps(payload).encode("utf-8")

    with TestClient(app) as client:
        resp = client.post(
            "/webhooks/dograh?agent_name=Renewal%20Bot",
            content=raw_body,
            headers={"X-Dograh-Signature": _sign_hmac(raw_body)},
        )
        assert resp.status_code == 204

    calls = [c for c in get_all_calls() if c["platform"] == "dograh" and c["external_id"] == "dg_node_100"]
    assert len(calls) == 1
    row = calls[0]
    assert row["status"] == "completed"
    assert row["agent_id"] == "Renewal Bot"
    assert row["duration_seconds"] == 65.5
    assert row["duration_ms"] == 65500
    assert row["summary"] == "Customer verified appointment."
    assert row["recording_url"] == "https://cdn.dograh.com/rec/dg_node_100.mp3"
    assert "assistant: Hello!" in row["transcript"]
    assert row["raw_metadata"]["initial_context"] == {"campaign": "renewal"}
    assert row["raw_metadata"]["gathered_context"] == {"confirmed": True}
    assert row["raw_metadata"]["agent_name"] == "Renewal Bot"

    # Zero-duration preservation & unsafe recording_url rejection
    zero_norm = normalize_dograh_call({
        "workflow_run_id": "dg_zero",
        "duration_seconds": 0,
        "recording_url": "javascript:alert(1)",
        "transcript_url": "ftp://bad.example/tx.txt",
    })
    assert zero_norm.duration_seconds == 0.0
    assert zero_norm.duration_ms == 0
    assert zero_norm.recording_url is None
    assert "transcript_url" not in zero_norm.raw_metadata


def test_dograh_transcript_url_hydration_and_error_resilience(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("DOGRAH_WEBHOOK_SECRET", _TEST_SECRET)
    monkeypatch.setenv("DOGRAH_FETCH_TRANSCRIPT_URL", "true")

    real_async_client = httpx.AsyncClient

    def _mock_client_ok(*args, **kwargs):
        async def _handler(req: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={"messages": [{"role": "user", "content": "Hydrated line"}]},
            )

        return real_async_client(transport=httpx.MockTransport(_handler))

    payload_ok = {
        "event": "workflow_run.completed",
        "event_id": "dg_hyd_ok_1",
        "workflow_run_id": "dg_hyd_1",
        "status": "completed",
        "transcript_url": "https://cdn.dograh.com/tx/dg_hyd_1.json",
    }
    raw_ok = json.dumps(payload_ok).encode("utf-8")
    fake_dns = [(2, 1, 6, "", ("93.184.216.34", 0))]
    with patch("connectors.dograh.router.socket.getaddrinfo", return_value=fake_dns):
        with patch("connectors.dograh.router.httpx.AsyncClient", side_effect=_mock_client_ok):
            with TestClient(app) as client:
                assert (
                    client.post(
                        "/webhooks/dograh",
                        content=raw_ok,
                        headers={"X-Dograh-Signature": _sign_hmac(raw_ok)},
                    ).status_code
                    == 204
                )

    rows = [c for c in get_all_calls() if c["platform"] == "dograh" and c["external_id"] == "dg_hyd_1"]
    assert len(rows) == 1
    assert rows[0]["transcript"] == "user: Hydrated line"

    # Error resilience: 500 from transcript_url still saves base row
    def _mock_client_err(*args, **kwargs):
        async def _handler(req: httpx.Request) -> httpx.Response:
            return httpx.Response(500, text="boom")

        return real_async_client(transport=httpx.MockTransport(_handler))

    payload_err = {
        "event": "workflow_run.completed",
        "event_id": "dg_hyd_err_1",
        "workflow_run_id": "dg_hyd_2",
        "status": "completed",
        "summary": "Base summary saved",
        "transcript_url": "https://cdn.dograh.com/tx/dg_hyd_2.json",
    }
    raw_err = json.dumps(payload_err).encode("utf-8")
    with patch("connectors.dograh.router.socket.getaddrinfo", return_value=fake_dns):
        with patch("connectors.dograh.router.httpx.AsyncClient", side_effect=_mock_client_err):
            with TestClient(app) as client:
                assert (
                    client.post(
                        "/webhooks/dograh",
                        content=raw_err,
                        headers={"X-Dograh-Signature": _sign_hmac(raw_err)},
                    ).status_code
                    == 204
                )

    rows_err = [c for c in get_all_calls() if c["platform"] == "dograh" and c["external_id"] == "dg_hyd_2"]
    assert len(rows_err) == 1
    assert rows_err[0]["summary"] == "Base summary saved"


def test_dograh_deduplication_and_lifecycle_merge(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("DOGRAH_WEBHOOK_SECRET", _TEST_SECRET)
    e1 = {
        "event": "workflow_run.started",
        "event_id": "dg_lc_1",
        "workflow_run_id": "dg_merge_1",
        "workflow_id": "wf_1",
        "status": "running",
        "started_at": "2026-12-10T12:00:00Z",
    }
    e2 = {
        "event": "workflow_run.completed",
        "event_id": "dg_lc_2",
        "workflow_run_id": "dg_merge_1",
        "status": "completed",
        "summary": "Merged summary",
        "transcript": "assistant: Done",
        "recording_url": "https://cdn.dograh.com/rec/dg_merge_1.mp3",
    }
    with TestClient(app) as client:
        for ev in (e1, e2, e2):
            raw = json.dumps(ev).encode("utf-8")
            assert (
                client.post(
                    "/webhooks/dograh",
                    content=raw,
                    headers={"X-Dograh-Signature": _sign_hmac(raw)},
                ).status_code
                == 204
            )

    rows = [c for c in get_all_calls() if c["platform"] == "dograh" and c["external_id"] == "dg_merge_1"]
    assert len(rows) == 1
    assert rows[0]["agent_id"] == "wf_1"
    assert rows[0]["status"] == "completed"
    assert rows[0]["summary"] == "Merged summary"
    assert rows[0]["recording_url"] == "https://cdn.dograh.com/rec/dg_merge_1.mp3"


@pytest.mark.anyio
async def test_dograh_rest_sync_calls_and_guards(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("DOGRAH_API_KEY", "   ")
    with pytest.raises(ValueError):
        await sync_calls()

    seen_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_urls.append(str(request.url))
        assert request.headers.get("authorization") == "Bearer dg_api_key_1"
        assert request.headers.get("x-api-key") == "dg_api_key_1"
        if "cursor=cur_2" in str(request.url):
            # Repeated cursor cur_2 -> cycle guard should stop after this page
            return httpx.Response(
                200,
                json={
                    "runs": [{"workflow_run_id": "dg_rest_2", "status": "completed"}],
                    "next_cursor": "cur_2",
                },
            )
        return httpx.Response(
            200,
            json={
                "runs": [
                    {"workflow_run_id": "dg_rest_1", "status": "completed"},
                    {"status": "completed"},  # missing ID -> skipped
                ],
                "next_cursor": "cur_2",
            },
        )

    transport = httpx.MockTransport(handler)
    with patch(
        "connectors.dograh.client.httpx.AsyncClient",
        return_value=httpx.AsyncClient(transport=transport),
    ):
        calls = await sync_calls(api_key="dg_api_key_1", workflow_id="wf_99", max_pages=5)

    assert len(calls) == 2
    assert {c.external_id for c in calls} == {"dg_rest_1", "dg_rest_2"}
    assert len(seen_urls) == 2
    assert "/workflow/wf_99/runs" in seen_urls[0]
