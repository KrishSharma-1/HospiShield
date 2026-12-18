"""Optional external notification dispatcher (SMTP email and Slack/Teams webhook)."""

from __future__ import annotations

import json
import smtplib
import urllib.request
from email.message import EmailMessage

from app.core.config import get_settings


def dispatch_external_alert(*, title: str, severity: str, message: str) -> dict[str, bool]:
    """
    Send optional alert to configured Slack/Teams webhook and/or SMTP email.
    Fails softly so external transport outages never block security event persistence.
    """
    settings = get_settings()
    dispatched = {"webhook": False, "email": False}

    if settings.ALERT_WEBHOOK_URL.strip():
        try:
            payload = json.dumps(
                {
                    "text": f"*{title}* ({severity})\n{message}",
                    "title": title,
                    "severity": severity,
                    "message": message,
                }
            ).encode("utf-8")
            req = urllib.request.Request(
                settings.ALERT_WEBHOOK_URL.strip(),
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=3.0) as resp:
                if 200 <= resp.status < 300:
                    dispatched["webhook"] = True
        except Exception:
            pass

    if settings.SMTP_HOST.strip() and settings.ALERT_EMAIL_TO.strip():
        try:
            msg = EmailMessage()
            msg["Subject"] = f"[HospitalShield {severity}] {title}"
            msg["From"] = settings.SMTP_USER.strip() or "alerts@hospitalshield.local"
            msg["To"] = settings.ALERT_EMAIL_TO.strip()
            msg.set_content(message)
            with smtplib.SMTP(settings.SMTP_HOST.strip(), settings.SMTP_PORT, timeout=3.0) as smtp:
                if settings.SMTP_USER.strip() and settings.SMTP_PASSWORD:
                    smtp.starttls()
                    smtp.login(settings.SMTP_USER.strip(), settings.SMTP_PASSWORD)
                smtp.send_message(msg)
            dispatched["email"] = True
        except Exception:
            pass

    return dispatched
