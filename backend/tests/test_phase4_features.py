"""Phase 4 backend feature tests: alert triage, FP tuning, top risky users, webhooks/SMTP, sessions, and password reset."""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest.mock import MagicMock

from sqlalchemy import select

from app.core.config import get_settings
from app.models import SecurityPolicy
from app.services.notification_service import dispatch_external_alert


def _login(client, username: str, password: str) -> str:
    r = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


def test_alert_triage_fp_tuning_and_dashboard_risky_users(test_env):
    client, SessionFactory, _settings = test_env
    sec_tok = _login(client, "sec_karthik", "SecOps@Shield2026!")

    # Trigger bulk download simulation -> generates bulk_data_download event for nurse_priya
    sim = client.post("/api/v1/simulations/run/bulk_download", headers={"Authorization": f"Bearer {sec_tok}"})
    assert sim.status_code == 200
    ev = sim.json()["events_generated"][0]

    # Verify dashboard includes top_risky_users and system_health
    dash = client.get("/api/v1/security/dashboard", headers={"Authorization": f"Bearer {sec_tok}"}).json()
    assert dash["system_health"]["database"] == "ok"
    assert len(dash["top_risky_users"]) >= 1
    assert dash["top_risky_users"][0]["username"] == "nurse_priya"

    with SessionFactory() as db:
        before_thresh = int(
            db.scalar(select(SecurityPolicy).where(SecurityPolicy.key == "bulk_download_threshold")).value
        )

    # Triage: assign to sec_karthik (id 6), add notes, mark false_positive -> auto-tunes threshold!
    triage = client.patch(
        f"/api/v1/security/events/{ev['id']}",
        json={
            "status": "false_positive",
            "assigned_analyst_id": 6,
            "triage_notes": "Confirmed scheduled ward chart export.",
        },
        headers={"Authorization": f"Bearer {sec_tok}"},
    )
    assert triage.status_code == 200
    assert triage.json()["status"] == "false_positive"
    assert triage.json()["triage_notes"] == "Confirmed scheduled ward chart export."
    assert "bulk_download_threshold" in (triage.json()["tuning_applied"] or "")

    with SessionFactory() as db:
        after_thresh = int(
            db.scalar(select(SecurityPolicy).where(SecurityPolicy.key == "bulk_download_threshold")).value
        )
        assert after_thresh == before_thresh + 1


def test_webhook_and_smtp_external_notifications(monkeypatch):
    received_payloads: list[dict] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length).decode("utf-8")
            received_payloads.append(json.loads(body))
            self.send_response(200)
            self.end_headers()

        def log_message(self, format, *args):
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    t = threading.Thread(target=server.handle_request, daemon=True)
    t.start()

    fake_smtp_instance = MagicMock()
    fake_smtp_cls = MagicMock()
    fake_smtp_cls.return_value.__enter__.return_value = fake_smtp_instance

    monkeypatch.setenv("ALERT_WEBHOOK_URL", f"http://127.0.0.1:{port}/hook")
    monkeypatch.setenv("SMTP_HOST", "smtp.hospitalshield.local")
    monkeypatch.setenv("ALERT_EMAIL_TO", "soc@hospitalshield.local")
    monkeypatch.setattr("app.services.notification_service.smtplib.SMTP", fake_smtp_cls)
    get_settings.cache_clear()

    res = dispatch_external_alert(title="Test High Alert", severity="High", message="Synthetic webhook & SMTP check")
    t.join(timeout=3)
    server.server_close()
    get_settings.cache_clear()

    assert res["webhook"] is True
    assert res["email"] is True
    assert len(received_payloads) == 1
    assert received_payloads[0]["severity"] == "High"
    fake_smtp_instance.send_message.assert_called_once()


def test_session_management_change_password_and_reset_flow(test_env):
    client, _SessionFactory, _settings = test_env

    # Create two sessions for dr_vikram
    tok1 = _login(client, "dr_vikram", "Doctor@Shield2026!")
    tok2 = _login(client, "dr_vikram", "Doctor@Shield2026!")

    sess_res = client.get("/api/v1/auth/sessions", headers={"Authorization": f"Bearer {tok2}"})
    assert sess_res.status_code == 200
    sessions = sess_res.json()
    assert len(sessions) >= 2
    other = next(s for s in sessions if not s["is_current"])

    # Revoke first session via API
    rev = client.delete(f"/api/v1/auth/sessions/{other['id']}", headers={"Authorization": f"Bearer {tok2}"})
    assert rev.status_code == 200
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {tok1}"}).status_code == 401

    # Self-service change password
    chg = client.post(
        "/api/v1/auth/change-password",
        json={"current_password": "Doctor@Shield2026!", "new_password": "Doctor@NewPass2026!"},
        headers={"Authorization": f"Bearer {tok2}"},
    )
    assert chg.status_code == 200

    # Self-service password reset request + confirm
    req_rst = client.post("/api/v1/auth/password-reset/request", json={"username_or_email": "dr_vikram"})
    assert req_rst.status_code == 200
    dev_token = req_rst.json()["dev_reset_token"]
    assert dev_token is not None

    conf = client.post(
        "/api/v1/auth/password-reset/confirm",
        json={"token": dev_token, "new_password": "Doctor@ResetPass2026!"},
    )
    assert conf.status_code == 200

    # Old password fails, new password succeeds, and reused token fails
    assert client.post("/api/v1/auth/login", json={"username": "dr_vikram", "password": "Doctor@NewPass2026!"}).status_code == 401
    assert client.post("/api/v1/auth/login", json={"username": "dr_vikram", "password": "Doctor@ResetPass2026!"}).status_code == 200
    assert client.post("/api/v1/auth/password-reset/confirm", json={"token": dev_token, "new_password": "AnotherPassword123!"}).status_code == 400
