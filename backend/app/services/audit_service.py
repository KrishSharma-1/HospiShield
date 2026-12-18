"""Tamper-evident hash-chained audit logging and verification service (race-safe & commit-coupled)."""

import json
import threading
from pathlib import Path
from typing import Any, Dict, Optional

from sqlalchemy import desc, event, select
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import compute_audit_entry_hash, utc_now
from app.models import AuditLog

_audit_write_lock = threading.Lock()
_mirror_file_lock = threading.Lock()
_PENDING_MIRROR_KEY = "_pending_audit_mirror_records"


def _serialize_details(details: Optional[Dict[str, Any]]) -> str:
    if not details:
        return "{}"
    redacted: Dict[str, Any] = {}
    blocked_keys = {"password", "password_hash", "otp", "code", "token", "secret", "mfa_secret", "mfa_secret_enc"}
    for k, v in details.items():
        if k.lower() in blocked_keys:
            redacted[k] = "[REDACTED]"
        else:
            redacted[k] = v
    return json.dumps(redacted, sort_keys=True, default=str)


def _format_mirror_record(entry: AuditLog) -> Dict[str, Any]:
    return {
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
    }


def _flush_pending_mirror_records(session: Session) -> None:
    pending = session.info.pop(_PENDING_MIRROR_KEY, None)
    if not pending:
        return
    settings = get_settings()
    mirror_path = Path(settings.AUDIT_MIRROR_PATH)
    mirror_path.parent.mkdir(parents=True, exist_ok=True)
    with _mirror_file_lock:
        with mirror_path.open("a", encoding="utf-8") as fh:
            for rec in pending:
                fh.write(json.dumps(rec, sort_keys=True) + "\n")


@event.listens_for(Session, "after_commit")
def _on_session_after_commit(session: Session) -> None:
    _flush_pending_mirror_records(session)


@event.listens_for(Session, "after_rollback")
def _on_session_after_rollback(session: Session) -> None:
    session.info.pop(_PENDING_MIRROR_KEY, None)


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
    """
    Append a hash-chained entry to audit_logs safely under concurrency.
    Mirror file writes are deferred until db.commit() succeeds.
    """
    details_json = _serialize_details(details)
    last_exc: Optional[Exception] = None

    with _audit_write_lock:
        for _attempt in range(5):
            try:
                with db.begin_nested():
                    stmt = select(AuditLog).order_by(desc(AuditLog.sequence_no)).limit(1)
                    if db.bind and db.bind.dialect.name != "sqlite":
                        stmt = stmt.with_for_update()
                    last_entry = db.scalar(stmt)
                    seq_no = (last_entry.sequence_no + 1) if last_entry else 1
                    prev_hash = last_entry.entry_hash if last_entry else ("0" * 64)
                    created_at = utc_now()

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

                pending = db.info.setdefault(_PENDING_MIRROR_KEY, [])
                pending.append(_format_mirror_record(entry))
                return entry
            except (IntegrityError, OperationalError) as exc:
                last_exc = exc
                continue

    raise RuntimeError("Failed to append audit log entry after concurrency retries.") from last_exc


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

    mirror_map = _read_mirror_map()
    mirror_in_sync = all(mirror_map.get(e.sequence_no) == e.entry_hash for e in entries) if entries else True

    return {
        "valid": True,
        "checked_entries": len(entries),
        "mirror_entries": len(mirror_map),
        "mirror_in_sync": mirror_in_sync,
        "broken_at_sequence": None,
        "message": "Audit hash chain verified intact across all recorded entries.",
    }


def _read_mirror_map() -> Dict[int, str]:
    settings = get_settings()
    mirror_path = Path(settings.AUDIT_MIRROR_PATH)
    if not mirror_path.exists():
        return {}
    entries: Dict[int, str] = {}
    with _mirror_file_lock:
        with mirror_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                    seq = int(obj["sequence_no"])
                    entries[seq] = str(obj.get("entry_hash", ""))
                except (json.JSONDecodeError, KeyError, ValueError, TypeError):
                    entries[-len(entries) - 1] = "CORRUPT_LINE"
    return entries


def _count_mirror_entries() -> int:
    return len(_read_mirror_map())
