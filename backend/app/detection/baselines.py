"""Per-user behavioural baselines, hospital timezone shift evaluation, roster & break-glass checks."""

from __future__ import annotations

import ipaddress
import json
from datetime import datetime, timezone
from typing import Any, List, Optional
from zoneinfo import ZoneInfo

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import utc_now
from app.models import BreakGlassSession, RosterException, User, UserBaseline


def to_hospital_local(dt: Optional[datetime] = None) -> datetime:
    """Convert UTC (or naive UTC) datetime into configured hospital timezone (default Asia/Kolkata)."""
    settings = get_settings()
    target = dt or utc_now()
    if target.tzinfo is None:
        target = target.replace(tzinfo=timezone.utc)
    return target.astimezone(ZoneInfo(settings.HOSPITAL_TIMEZONE))


def is_within_shift(start_hour: int, end_hour: int, local_hour: int) -> bool:
    """Evaluate day shifts (start <= end) and overnight shifts (start > end, e.g. 20 -> 6)."""
    if start_hour <= end_hour:
        return start_hour <= local_hour <= end_hour
    return local_hour >= start_hour or local_hour <= end_hour


def ip_subnet(ip_str: str) -> str:
    """Extract /24 IPv4 (or /48 IPv6) subnet label for behavioural IP grouping."""
    try:
        addr = ipaddress.ip_address(ip_str)
        if addr.version == 4:
            net = ipaddress.ip_network(f"{ip_str}/24", strict=False)
            return str(net)
        net6 = ipaddress.ip_network(f"{ip_str}/48", strict=False)
        return str(net6)
    except ValueError:
        return ip_str


def has_active_roster_exception(db: Session, user_id: int, at_time: Optional[datetime] = None) -> bool:
    now = at_time or utc_now()
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    rows = db.scalars(select(RosterException).where(RosterException.user_id == user_id)).all()
    for row in rows:
        s = row.start_at.replace(tzinfo=timezone.utc) if row.start_at.tzinfo is None else row.start_at
        e = row.end_at.replace(tzinfo=timezone.utc) if row.end_at.tzinfo is None else row.end_at
        if s <= now <= e:
            return True
    return False


def has_active_break_glass(
    db: Session, user_id: int, patient_id: int, at_time: Optional[datetime] = None
) -> Optional[BreakGlassSession]:
    now = at_time or utc_now()
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    rows = db.scalars(
        select(BreakGlassSession).where(
            BreakGlassSession.user_id == user_id,
            BreakGlassSession.patient_id == patient_id,
            BreakGlassSession.revoked_at.is_(None),
        )
    ).all()
    for row in rows:
        exp = row.expires_at.replace(tzinfo=timezone.utc) if row.expires_at.tzinfo is None else row.expires_at
        if exp > now:
            return row
    return None


def _shift_hours_list(start_hour: int, end_hour: int) -> List[int]:
    return [h for h in range(24) if is_within_shift(start_hour, end_hour, h)]


def get_or_create_baseline(db: Session, user: User) -> UserBaseline:
    baseline = db.scalar(select(UserBaseline).where(UserBaseline.user_id == user.id))
    if baseline is None:
        ips = [user.last_known_ip] if user.last_known_ip else ["127.0.0.1"]
        subnets = [ip_subnet(ip) for ip in ips]
        baseline = UserBaseline(
            user_id=user.id,
            usual_hours_json=json.dumps(_shift_hours_list(user.work_start_hour, user.work_end_hour)),
            usual_ips_json=json.dumps(ips),
            usual_subnets_json=json.dumps(list(dict.fromkeys(subnets))),
            usual_patients_json="[]",
            usual_departments_json=json.dumps([user.department_id]),
            avg_daily_views="4.0",
            std_daily_views="2.0",
            avg_daily_downloads="1.0",
            std_daily_downloads="1.0",
            sample_count=1,
        )
        db.add(baseline)
        db.flush()
    return baseline


def _load_list(raw: str) -> List[Any]:
    try:
        val = json.loads(raw)
        return val if isinstance(val, list) else []
    except json.JSONDecodeError:
        return []


def update_baseline_from_activity(
    db: Session,
    *,
    user: User,
    ip_address: Optional[str] = None,
    patient_id: Optional[int] = None,
    department_id: Optional[int] = None,
    observed_views: Optional[int] = None,
    observed_downloads: Optional[int] = None,
    at_time: Optional[datetime] = None,
    learn_ip: bool = False,
) -> UserBaseline:
    """Incrementally update per-user behavioural baseline from benign activity."""
    b = get_or_create_baseline(db, user)
    local_dt = to_hospital_local(at_time)
    hours = _load_list(b.usual_hours_json)
    if local_dt.hour not in hours and is_within_shift(user.work_start_hour, user.work_end_hour, local_dt.hour):
        hours.append(local_dt.hour)
        b.usual_hours_json = json.dumps(sorted(set(hours)))

    if learn_ip and ip_address:
        ips = _load_list(b.usual_ips_json)
        if ip_address not in ips:
            ips = (ips + [ip_address])[-10:]
            b.usual_ips_json = json.dumps(ips)
        subnets = _load_list(b.usual_subnets_json)
        sub = ip_subnet(ip_address)
        if sub not in subnets:
            subnets = (subnets + [sub])[-10:]
            b.usual_subnets_json = json.dumps(subnets)

    if patient_id is not None:
        pats = _load_list(b.usual_patients_json)
        if patient_id not in pats:
            pats = (pats + [patient_id])[-50:]
            b.usual_patients_json = json.dumps(pats)

    if department_id is not None:
        depts = _load_list(b.usual_departments_json)
        if department_id not in depts:
            depts = (depts + [department_id])[-10:]
            b.usual_departments_json = json.dumps(depts)

    alpha = 0.2
    if observed_views is not None:
        prev_avg = float(b.avg_daily_views)
        prev_std = float(b.std_daily_views)
        new_avg = (1 - alpha) * prev_avg + alpha * float(observed_views)
        new_std = max(1.0, (1 - alpha) * prev_std + alpha * abs(float(observed_views) - prev_avg))
        b.avg_daily_views = f"{new_avg:.2f}"
        b.std_daily_views = f"{new_std:.2f}"

    if observed_downloads is not None:
        prev_avg_d = float(b.avg_daily_downloads)
        prev_std_d = float(b.std_daily_downloads)
        new_avg_d = (1 - alpha) * prev_avg_d + alpha * float(observed_downloads)
        new_std_d = max(1.0, (1 - alpha) * prev_std_d + alpha * abs(float(observed_downloads) - prev_avg_d))
        b.avg_daily_downloads = f"{new_avg_d:.2f}"
        b.std_daily_downloads = f"{new_std_d:.2f}"

    b.sample_count += 1
    db.flush()
    return b


def compute_volume_zscore(observed: float, avg: float, std: float) -> float:
    return (observed - avg) / max(std, 1.0)


def check_ip_against_baseline(baseline: UserBaseline, ip_address: str) -> bool:
    """Return True if ip_address or its subnet is in user's baseline."""
    ips = _load_list(baseline.usual_ips_json)
    subnets = _load_list(baseline.usual_subnets_json)
    return ip_address in ips or ip_subnet(ip_address) in subnets


def build_unusual_summary(
    *,
    user: User,
    baseline: UserBaseline,
    ip_address: str,
    at_time: Optional[datetime] = None,
    patient_id: Optional[int] = None,
    department_id: Optional[int] = None,
) -> str:
    """Produce a plain-English 'unusual for this user?' baseline comparison."""
    notes: List[str] = []
    local_dt = to_hospital_local(at_time)
    if not check_ip_against_baseline(baseline, ip_address):
        notes.append(f"Unseen IP/subnet {ip_address} (usual: {', '.join(_load_list(baseline.usual_ips_json)[:3])})")
    if not is_within_shift(user.work_start_hour, user.work_end_hour, local_dt.hour):
        notes.append(
            f"Local hour {local_dt.strftime('%H:%M %Z')} outside shift {user.work_start_hour:02d}:00-{user.work_end_hour:02d}:00"
        )
    usual_depts = _load_list(baseline.usual_departments_json)
    if department_id is not None and usual_depts and department_id not in usual_depts:
        notes.append(f"Department #{department_id} outside baseline departments {usual_depts}")
    if patient_id is not None:
        usual_pats = _load_list(baseline.usual_patients_json)
        if usual_pats and patient_id not in usual_pats:
            notes.append(f"Patient #{patient_id} not in user's usual patient cohort")
    return "; ".join(notes) if notes else "Activity aligns with user's historical baseline."
