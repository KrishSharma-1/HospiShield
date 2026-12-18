"""Tamper-evident hash-chained audit logging and verification service."""

import json
from pathlib import Path
from typing import Any, Dict, Optional

from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import compute_audit_entry_hash, utc_now
from app.models import AuditLog


def _serialize_details(details: Optional[Dict[str, Any]]) -> str:
    if not details:
        return "{}"
    # Redact sensitive keys defensively before persisting
    redacted = {}
    blocked_keys = {"password", "password_hash", "otp", "code", "token", "secret", "mfa_secret"}
    for k, v in details.items():
        if k.lower() in blocked_keys:
            redacted[k] = "[REDACTED]"
        else:
            redacted[k] = v
    return json.dumps(redacted, sort_keys=True, default=str)


def _append_mirror(entry: AuditLog) -> None:
    settings = get_settings()
    mirror_path = Path(settings.AUDIT_MIRROR_PATH)
    mirror_path.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(
        {
            "sequence_no": entry.sequence_no,
            "user_id": entry.user_id,
            "action": entry.action,
            "resource_type": entry.resource_type,
            "resource_id": entry.resource_id,
            "result": entry.result,
            "session_id": entry.session_id,
            "request_id": entry.request_id,
            "details_json": entry.details_json,
            "prev_hash": entry.prev_hash,
            "entry_hash": entry.entry_hash,
            "created_at": entry.created_at.isoformat(),
        },
        sort_keys=True,
    )
    with mirror_path.open("a", encoding="utf-8") as fh:
        fh.write(line + "\n")


def write_audit_log(
    db: Session,
    *,
    user_id: Optional[int],
    action: str,
    resource_type: str,
    resource_id: str,
    result: str,
    session_id: Optional[str],
    request_id: str,
    details: Optional[Dict[str, Any]] = None,
) -> AuditLog:
    """Append a hash-chained entry to audit_logs and external append-only mirror."""
    last_entry = db.scalar(select(AuditLog).order_by(desc(AuditLog.sequence_no)).limit(1))
    seq_no = (last_entry.sequence_no + 1) if last_entry else 1
    prev_hash = last_entry.entry_hash if last_entry else ("0" * 64)
    created_at = utc_now()
    details_json = _serialize_details(details)

    entry_hash = compute_audit_entry_hash(
        sequence_no=seq_no,
        prev_hash=prev_hash,
        user_id=user_id,
        action=action,
        resource_type=resource_type,
        resource_id=str(resource_id),
        result=result,
        session_id=session_id,
        request_id=request_id,
        details_json=details_json,
        created_at_iso=created_at.isoformat(),
    )

    entry = AuditLog(
        sequence_no=seq_no,
        user_id=user_id,
        action=action,
        resource_type=resource_type,
        resource_id=str(resource_id),
        result=result,
        session_id=session_id,
        request_id=request_id,
        details_json=details_json,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
        created_at=created_at,
    )
    db.add(entry)
    db.flush()
    _append_mirror(entry)
    return entry


def verify_audit_chain(db: Session) -> Dict[str, Any]:
    """Verify hash-chain continuity across audit_logs and compare with external JSONL mirror."""
    entries = db.scalars(select(AuditLog).order_by(AuditLog.sequence_no.asc())).all()
    expected_prev = "0" * 64
    expected_seq = 1

    for entry in entries:
        if entry.sequence_no != expected_seq:
            return {
                "valid": False,
                "checked_entries": len(entries),
                "mirror_entries": _count_mirror_entries(),
                "mirror_in_sync": False,
                "broken_at_sequence": expected_seq,
                "message": f"Sequence gap detected at sequence_no={expected_seq}.",
            }
        if entry.prev_hash != expected_prev:
            return {
                "valid": False,
                "checked_entries": len(entries),
                "mirror_entries": _count_mirror_entries(),
                "mirror_in_sync": False,
                "broken_at_sequence": entry.sequence_no,
                "message": f"Previous hash mismatch at sequence_no={entry.sequence_no}.",
            }

        created_iso = entry.created_at.isoformat()
        # Normalize naive datetimes returned by SQLite if tzinfo was stripped
        if entry.created_at.tzinfo is None:
            from datetime import timezone
            created_iso = entry.created_at.replace(tzinfo=timezone.utc).isoformat()

        recomputed = compute_audit_entry_hash(
            sequence_no=entry.sequence_no,
            prev_hash=entry.prev_hash,
            user_id=entry.user_id,
            action=entry.action,
            resource_type=entry.resource_type,
            resource_id=entry.resource_id,
            result=entry.result,
            session_id=entry.session_id,
            request_id=entry.request_id,
            details_json=entry.details_json,
            created_at_iso=created_iso,
        )
        if recomputed != entry.entry_hash:
            return {
                "valid": False,
                "checked_entries": len(entries),
                "mirror_entries": _count_mirror_entries(),
                "mirror_in_sync": False,
                "broken_at_sequence": entry.sequence_no,
                "message": f"Hash verification failed at sequence_no={entry.sequence_no} (possible row modification).",
            }

        expected_prev = entry.entry_hash
        expected_seq += 1

    mirror_hashes = _read_mirror_hashes()
    db_hashes = [e.entry_hash for e in entries]
    mirror_in_sync = len(mirror_hashes) >= len(db_hashes) and mirror_hashes[-len(db_hashes):] == db_hashes if db_hashes else True

    return {
        "valid": True,
        "checked_entries": len(entries),
        "mirror_entries": len(mirror_hashes),
        "mirror_in_sync": mirror_in_sync,
        "broken_at_sequence": None,
        "message": "Audit hash chain verified intact across all recorded entries.",
    }


def _read_mirror_hashes() -> list[str]:
    settings = get_settings()
    mirror_path = Path(settings.AUDIT_MIRROR_PATH)
    if not mirror_path.exists():
        return []
    hashes: list[str] = []
    with mirror_path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                hashes.append(obj.get("entry_hash", ""))
            except json.JSONDecodeError:
                hashes.append("CORRUPT_LINE")
    return hashes


def _count_mirror_entries() -> int:
    return len(_read_mirror_hashes())
