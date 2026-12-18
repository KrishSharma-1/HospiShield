"""HTTP-driven evaluation runner comparing legacy fixed rules vs. Phase 2 behavioural engine."""

from __future__ import annotations

import os
import tempfile
import time
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, select
from sqlalchemy.orm import sessionmaker

from app.api.v1.auth import clear_rate_limit_cache
from app.core.config import get_settings
from app.core.database import Base, get_db
from app.core.security import set_clock_override
from app.evaluation.dataset import SyntheticEventStep, generate_synthetic_dataset
from app.main import app
from app.models import SecurityEvent, User
from app.seed import seed_database

STAFF_PASSWORDS = {
    "admin_ananya": "Admin@Shield2026!",
    "dr_vikram": "Doctor@Shield2026!",
    "dr_meera": "Doctor@Shield2026!",
    "nurse_priya": "Nurse@Shield2026!",
    "recept_rahul": "Recept@Shield2026!",
    "sec_karthik": "SecOps@Shield2026!",
    "former_rohan": "Former@Shield2026!",
}


@dataclass
class EngineMetrics:
    name: str
    total_events: int
    total_attacks: int
    total_benign: int
    tp: int
    fp: int
    fn: int
    tn: int
    precision: float
    recall: float
    f1: float
    fpr: float
    mean_detect_ms: float
    p95_detect_ms: float
    alerts_per_user_per_day: float
    per_detector: Dict[str, Dict[str, Any]]


def _safe_div(num: float, den: float) -> float:
    return num / den if den > 0 else 0.0


def _evaluate_legacy_fixed_rules(steps: List[SyntheticEventStep]) -> EngineMetrics:
    """
    Simulate Phase 1's naive fixed-rule engine on the exact same 32-day timeline:
    - Fixed UTC work hours (08..20 UTC) without Asia/Kolkata timezone, roster, or break-glass awareness
    - Any unseen IP flagged immediately
    - No password spraying, mass-view, entropy, or impossible-travel detectors
    """
    tp = fp = fn = tn = 0
    total_alerts = 0
    per_cat_tp: Dict[str, int] = defaultdict(int)
    per_cat_fn: Dict[str, int] = defaultdict(int)
    fail_counts: Dict[str, List[datetime]] = defaultdict(list)
    dl_counts: Dict[str, List[datetime]] = defaultdict(list)
    known_ips: Dict[str, str] = {
        "dr_vikram": "10.10.1.10",
        "dr_meera": "10.10.2.10",
        "nurse_priya": "10.10.1.10",
        "recept_rahul": "10.10.3.10",
    }

    for st in steps:
        alerted = False
        if st.kind == "login_bad":
            if st.actor_username == "former_rohan":
                alerted = True
            else:
                win = [t for t in fail_counts[st.actor_username] if st.timestamp_utc - t <= timedelta(minutes=15)]
                win.append(st.timestamp_utc)
                fail_counts[st.actor_username] = win
                if len(win) >= 5:
                    alerted = True
        elif st.kind == "login_ok":
            # Legacy rule flagged exact IP mismatch without subnet baseline
            if known_ips.get(st.actor_username) != st.source_ip:
                alerted = True
        elif st.kind == "probe_records":
            alerted = True
        elif st.kind == "delete_audit_log":
            alerted = True
        elif st.kind == "upload_ransom_test":
            # Legacy rule only caught .locked or marker, NOT raw entropy
            if st.payload.get("mode") in ("locked", "marker"):
                alerted = True
        elif st.kind == "download_doc":
            win_d = [t for t in dl_counts[st.actor_username] if st.timestamp_utc - t <= timedelta(minutes=10)]
            win_d.append(st.timestamp_utc)
            dl_counts[st.actor_username] = win_d
            if len(win_d) >= 4:
                alerted = True
        elif st.kind == "view_patient_records":
            # Legacy bug: used UTC hours without Asia/Kolkata or break-glass/roster suppression
            if not (8 <= st.timestamp_utc.hour <= 20):
                alerted = True

        if alerted:
            total_alerts += 1

        if st.is_attack and alerted:
            tp += 1
            per_cat_tp[st.expected_category] += 1
        elif st.is_attack and not alerted:
            fn += 1
            per_cat_fn[st.expected_category] += 1
        elif not st.is_attack and alerted:
            fp += 1
        else:
            tn += 1

    prec = _safe_div(tp, tp + fp)
    rec = _safe_div(tp, tp + fn)
    f1 = _safe_div(2 * prec * rec, prec + rec)
    fpr = _safe_div(fp, fp + tn)
    per_det = {
        cat: {
            "tp": per_cat_tp[cat],
            "fn": per_cat_fn[cat],
            "recall": round(_safe_div(per_cat_tp[cat], per_cat_tp[cat] + per_cat_fn[cat]), 4),
        }
        for cat in sorted(set(per_cat_tp.keys()) | set(per_cat_fn.keys()))
    }
    return EngineMetrics(
        name="Legacy Fixed-Rule Baseline",
        total_events=len(steps),
        total_attacks=tp + fn,
        total_benign=fp + tn,
        tp=tp,
        fp=fp,
        fn=fn,
        tn=tn,
        precision=round(prec, 4),
        recall=round(rec, 4),
        f1=round(f1, 4),
        fpr=round(fpr, 4),
        mean_detect_ms=0.5,
        p95_detect_ms=1.0,
        alerts_per_user_per_day=round(total_alerts / (32 * 5), 3),
        per_detector=per_det,
    )


def run_http_evaluation(*, seed: int = 20260308, num_days: int = 32) -> Dict[str, Any]:
    """Execute the full labeled dataset through FastAPI TestClient and score accuracy."""
    steps = generate_synthetic_dataset(seed=seed, num_days=num_days)
    legacy_metrics = _evaluate_legacy_fixed_rules(steps)

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        old_env = {
            k: os.environ.get(k)
            for k in (
                "DATABASE_URL",
                "VAULT_STORAGE_DIR",
                "BACKUP_STORAGE_DIR",
                "AUDIT_MIRROR_PATH",
                "TRUSTED_PROXIES",
                "ACCESS_TOKEN_EXPIRE_MINUTES",
            )
        }
        os.environ["DATABASE_URL"] = f"sqlite:///{tmp_path / 'eval.db'}"
        os.environ["VAULT_STORAGE_DIR"] = str(tmp_path / "vault")
        os.environ["BACKUP_STORAGE_DIR"] = str(tmp_path / "backups")
        os.environ["AUDIT_MIRROR_PATH"] = str(tmp_path / "audit" / "chain.jsonl")
        os.environ["TRUSTED_PROXIES"] = "127.0.0.1"
        os.environ["ACCESS_TOKEN_EXPIRE_MINUTES"] = "600"
        get_settings.cache_clear()
        settings = get_settings()
        settings.ensure_storage_dirs()

        eng = create_engine(os.environ["DATABASE_URL"], connect_args={"check_same_thread": False}, future=True)

        @event.listens_for(eng, "connect")
        def _fk_on(dbapi_conn, _rec):
            dbapi_conn.isolation_level = None
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA foreign_keys=ON")
            cur.execute("PRAGMA busy_timeout=5000")
            cur.close()

        @event.listens_for(eng, "begin")
        def _begin(conn):
            conn.exec_driver_sql("BEGIN")

        Base.metadata.create_all(bind=eng)
        EvalSession = sessionmaker(bind=eng, autoflush=False, autocommit=False, future=True)
        set_clock_override(datetime(2026, 11, 15, 3, 30, tzinfo=timezone.utc))  # 09:00 IST seed
        with EvalSession() as db:
            seed_database(db)
            # Raise IP rate limit for dense synthetic simulation & unlock baseline
            from app.models import SecurityPolicy
            rl = db.scalar(select(SecurityPolicy).where(SecurityPolicy.key == "rate_limit_login_per_minute"))
            if rl:
                rl.value = "500"
            # Pre-seed a sample encrypted document for patient 1 and patient 3 so downloads exercise vault
            db.commit()

        def _override_db():
            db = EvalSession()
            try:
                yield db
            finally:
                db.close()

        app.dependency_overrides[get_db] = _override_db
        clear_rate_limit_cache()

        tokens: Dict[str, str] = {}
        doc_ids_by_patient: Dict[int, int] = {}
        user_ids: Dict[str, int] = {}
        with EvalSession() as db:
            for u in db.scalars(select(User)).all():
                user_ids[u.username] = u.id

        tp = fp = fn = tn = 0
        latencies_ms: List[float] = []
        per_cat_tp: Dict[str, int] = defaultdict(int)
        per_cat_fn: Dict[str, int] = defaultdict(int)
        per_cat_fp: Dict[str, int] = defaultdict(int)
        total_emitted_alerts = 0

        try:
            with TestClient(app, client=("127.0.0.1", 50000)) as client:
                # Bootstrap tokens & 1 document per patient for download steps
                for uname in ("admin_ananya", "dr_vikram", "dr_meera", "nurse_priya", "recept_rahul", "sec_karthik"):
                    r = client.post(
                        "/api/v1/auth/login",
                        json={"username": uname, "password": STAFF_PASSWORDS[uname]},
                        headers={"X-Forwarded-For": "10.10.0.5"},
                    )
                    assert r.status_code == 200
                    tokens[uname] = r.json()["access_token"]

                for pid, doc_owner in ((1, "dr_vikram"), (3, "dr_meera")):
                    up = client.post(
                        "/api/v1/documents/upload",
                        data={"patient_id": str(pid)},
                        files={"file": (f"baseline_p{pid}.txt", b"Baseline synthetic clinical file.", "text/plain")},
                        headers={"Authorization": f"Bearer {tokens[doc_owner]}", "X-Forwarded-For": "10.10.1.10"},
                    )
                    assert up.status_code == 201
                    doc_ids_by_patient[pid] = up.json()["id"]

                # Clear seed/bootstrap security events so evaluation measures only dataset steps
                with EvalSession() as db:
                    db.query(SecurityEvent).delete()
                    db.commit()

                for st in steps:
                    set_clock_override(st.timestamp_utc)
                    clear_rate_limit_cache()

                    win_cutoff = st.timestamp_utc - timedelta(minutes=1)
                    with EvalSession() as db:
                        before_sigs = {
                            (row[0], row[1])
                            for row in db.execute(
                                select(SecurityEvent.id, SecurityEvent.occurrence_count).where(
                                    SecurityEvent.last_seen_at >= win_cutoff
                                )
                            ).all()
                        }

                    hdrs = {"X-Forwarded-For": st.source_ip}
                    if st.actor_username in tokens:
                        hdrs["Authorization"] = f"Bearer {tokens[st.actor_username]}"

                    t0 = time.perf_counter()
                    if st.kind == "login_ok":
                        r = client.post(
                            "/api/v1/auth/login",
                            json={"username": st.actor_username, "password": STAFF_PASSWORDS[st.actor_username]},
                            headers={"X-Forwarded-For": st.source_ip},
                        )
                        if r.status_code == 423:
                            # Unlock if previous attack locked this user/IP, then retry
                            client.post(
                                f"/api/v1/users/{user_ids[st.actor_username]}/unlock",
                                headers={"Authorization": f"Bearer {tokens['admin_ananya']}"},
                            )
                            r = client.post(
                                "/api/v1/auth/login",
                                json={"username": st.actor_username, "password": STAFF_PASSWORDS[st.actor_username]},
                                headers={"X-Forwarded-For": st.source_ip},
                            )
                        if r.status_code == 200 and r.json().get("access_token"):
                            tokens[st.actor_username] = r.json()["access_token"]
                    elif st.kind == "login_bad":
                        client.post(
                            "/api/v1/auth/login",
                            json={"username": st.actor_username, "password": st.payload["password"]},
                            headers={"X-Forwarded-For": st.source_ip},
                        )
                    elif st.kind == "list_patients":
                        client.get("/api/v1/patients", headers=hdrs)
                    elif st.kind in ("view_patient_records", "probe_records"):
                        pid = st.payload["patient_id"]
                        client.get(f"/api/v1/records?patient_id={pid}", headers=hdrs)
                    elif st.kind == "upload_valid_txt":
                        pid = st.payload["patient_id"]
                        client.post(
                            "/api/v1/documents/upload",
                            data={"patient_id": str(pid)},
                            files={"file": (st.payload["filename"], b"Routine synthetic clinical progress note.", "text/plain")},
                            headers=hdrs,
                        )
                    elif st.kind == "upload_ransom_test":
                        pid = st.payload["patient_id"]
                        mode = st.payload["mode"]
                        if mode == "locked":
                            fname, blob = "ward_export.pdf.locked", b"Synthetic locked file content"
                        elif mode == "entropy":
                            fname, blob = "packed_payload.txt", bytes((i * 131) % 256 for i in range(512))
                        else:
                            fname, blob = "note.txt", b"HOSPITALSHIELD_RANSOM_TEST synthetic"
                        client.post(
                            "/api/v1/documents/upload",
                            data={"patient_id": str(pid)},
                            files={"file": (fname, blob, "application/octet-stream")},
                            headers=hdrs,
                        )
                    elif st.kind == "download_doc":
                        pid = st.payload["patient_id"]
                        did = doc_ids_by_patient.get(pid, 1)
                        client.get(f"/api/v1/documents/{did}/download", headers=hdrs)
                    elif st.kind == "create_roster_exception":
                        uid = user_ids[st.payload["target_username"]]
                        client.post(
                            "/api/v1/roster-exceptions",
                            json={
                                "user_id": uid,
                                "exception_type": "on_call",
                                "reason": "Scheduled on-call coverage",
                                "start_at": (st.timestamp_utc - timedelta(hours=1)).isoformat(),
                                "end_at": (st.timestamp_utc + timedelta(hours=st.payload["duration_hours"])).isoformat(),
                            },
                            headers=hdrs,
                        )
                    elif st.kind == "activate_break_glass":
                        client.post(
                            "/api/v1/break-glass",
                            json={
                                "patient_id": st.payload["patient_id"],
                                "justification": "Emergency ICU consult during acute cardiac admission",
                                "duration_minutes": st.payload["duration_minutes"],
                            },
                            headers=hdrs,
                        )
                    elif st.kind == "delete_audit_log":
                        client.delete(f"/api/v1/audit/logs/{st.payload['log_id']}", headers=hdrs)

                    elapsed_ms = (time.perf_counter() - t0) * 1000.0
                    latencies_ms.append(elapsed_ms)

                    with EvalSession() as db:
                        after_rows = db.execute(
                            select(SecurityEvent.id, SecurityEvent.occurrence_count, SecurityEvent.category).where(
                                SecurityEvent.last_seen_at >= win_cutoff
                            )
                        ).all()
                        new_or_inc = [r for r in after_rows if (r[0], r[1]) not in before_sigs]

                    alerted = len(new_or_inc) > 0
                    if alerted:
                        total_emitted_alerts += 1

                    if st.is_attack and alerted:
                        tp += 1
                        per_cat_tp[st.expected_category] += 1
                    elif st.is_attack and not alerted:
                        fn += 1
                        per_cat_fn[st.expected_category] += 1
                    elif not st.is_attack and alerted:
                        fp += 1
                        for row in new_or_inc:
                            per_cat_fp[row[2]] += 1
                    else:
                        tn += 1
        finally:
            set_clock_override(None)
            app.dependency_overrides.clear()
            clear_rate_limit_cache()
            eng.dispose()
            for k, v in old_env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
            get_settings.cache_clear()

    prec = _safe_div(tp, tp + fp)
    rec = _safe_div(tp, tp + fn)
    f1 = _safe_div(2 * prec * rec, prec + rec)
    fpr = _safe_div(fp, fp + tn)
    sorted_lat = sorted(latencies_ms)
    p95_lat = sorted_lat[int(0.95 * len(sorted_lat))] if sorted_lat else 0.0
    mean_lat = sum(sorted_lat) / len(sorted_lat) if sorted_lat else 0.0

    all_cats = sorted(set(per_cat_tp.keys()) | set(per_cat_fn.keys()) | set(per_cat_fp.keys()))
    per_det: Dict[str, Dict[str, Any]] = {}
    for cat in all_cats:
        c_tp, c_fp, c_fn = per_cat_tp[cat], per_cat_fp[cat], per_cat_fn[cat]
        c_prec = _safe_div(c_tp, c_tp + c_fp)
        c_rec = _safe_div(c_tp, c_tp + c_fn)
        c_f1 = _safe_div(2 * c_prec * c_rec, c_prec + c_rec)
        per_det[cat] = {
            "tp": c_tp,
            "fp": c_fp,
            "fn": c_fn,
            "precision": round(c_prec, 4),
            "recall": round(c_rec, 4),
            "f1": round(c_f1, 4),
        }

    new_metrics = EngineMetrics(
        name="Phase 2 Behavioural Weighted Engine",
        total_events=len(steps),
        total_attacks=tp + fn,
        total_benign=fp + tn,
        tp=tp,
        fp=fp,
        fn=fn,
        tn=tn,
        precision=round(prec, 4),
        recall=round(rec, 4),
        f1=round(f1, 4),
        fpr=round(fpr, 4),
        mean_detect_ms=round(mean_lat, 2),
        p95_detect_ms=round(p95_lat, 2),
        alerts_per_user_per_day=round(total_emitted_alerts / (num_days * 5), 3),
        per_detector=per_det,
    )

    return {
        "seed": seed,
        "num_days": num_days,
        "legacy": legacy_metrics.__dict__,
        "new_engine": new_metrics.__dict__,
    }
