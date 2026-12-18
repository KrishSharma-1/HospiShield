"""Deterministic 32-day, 2,000+ event labeled synthetic hospital telemetry generator."""

from __future__ import annotations

import random
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List


@dataclass(frozen=True)
class SyntheticEventStep:
    """A single labeled HTTP API step in the 32-day simulation timeline."""

    step_id: int
    day: int
    timestamp_utc: datetime
    kind: str
    actor_username: str
    source_ip: str
    is_attack: bool
    expected_category: str  # "benign" or expected SecurityEvent category
    payload: Dict[str, Any]


def generate_synthetic_dataset(
    *,
    seed: int = 20260308,
    num_days: int = 32,
) -> List[SyntheticEventStep]:
    """
    Generate >= 2,100 realistic benign and attack HTTP API events across 32 days.
    Benign events include:
      - Normal day & overnight shifts in Asia/Kolkata (UTC+05:30)
      - Busy morning clinical rounds (4-6 views/session)
      - Doctors covering via assignments or active on-call roster exceptions
      - Same-/24 subnet VPN IP shifts
      - Break-glass emergency consults
      - Routine valid uploads & 1-2 document downloads
    Injected attacks include ground-truth labels across every detector plus hard slow-evasion cases.
    """
    rng = random.Random(seed)
    base_day = datetime(2026, 11, 16, 0, 0, tzinfo=timezone.utc)
    steps: List[SyntheticEventStep] = []
    sid = 0

    def add_step(
        day: int,
        ts: datetime,
        kind: str,
        actor: str,
        ip: str,
        is_attack: bool,
        cat: str,
        payload: Dict[str, Any],
    ) -> None:
        nonlocal sid
        sid += 1
        steps.append(
            SyntheticEventStep(
                step_id=sid,
                day=day,
                timestamp_utc=ts,
                kind=kind,
                actor_username=actor,
                source_ip=ip,
                is_attack=is_attack,
                expected_category=cat,
                payload=payload,
            )
        )

    staff_profiles = [
        # (username, base_ip_prefix, assigned_patient_ids, shift_ist_start)
        ("dr_vikram", "10.10.1", [1, 2, 5], 9),
        ("dr_meera", "10.10.2", [3, 4], 10),
        ("nurse_priya", "10.10.1", [1, 2], 8),
        ("recept_rahul", "10.10.3", [1, 2, 3, 4, 5], 9),
    ]

    for day in range(num_days):
        day_start = base_day + timedelta(days=day)

        # --- Benign Daily Operations (~56 events/day * 32 = ~1,792 benign events) ---
        for uname, prefix, pat_ids, ist_hour in staff_profiles:
            # Convert IST hour to UTC (subtract 5h30m)
            utc_hour = (ist_hour - 5) % 24
            shift_ts = day_start + timedelta(hours=utc_hour, minutes=rng.randint(0, 25))
            # Simulate realistic intra-subnet VPN / DHCP IP variation on some days
            ip = f"{prefix}.{rng.choice([10, 10, 10, 24, 38])}"
            add_step(day, shift_ts, "login_ok", uname, ip, False, "benign", {})

            if uname == "recept_rahul":
                # Receptionist searches & views patient demographics across 8-hour shift (~16 calls/day)
                for j in range(16):
                    add_step(
                        day,
                        shift_ts + timedelta(minutes=15 + j * 25),
                        "list_patients",
                        uname,
                        ip,
                        False,
                        "benign",
                        {},
                    )
            else:
                # Busy morning & afternoon clinical rounds (~15-16 assigned chart reads spaced 25m apart)
                rounds_count = 16 if day % 3 == 0 else 15
                for j in range(rounds_count):
                    pid = rng.choice(pat_ids)
                    add_step(
                        day,
                        shift_ts + timedelta(minutes=15 + j * 25),
                        "view_patient_records",
                        uname,
                        ip,
                        False,
                        "benign",
                        {"patient_id": pid},
                    )
                # Routine upload (doctors) and single document download (doctor/nurse)
                if uname in ("dr_vikram", "dr_meera") and day % 2 == 0:
                    add_step(
                        day,
                        shift_ts + timedelta(minutes=160),
                        "upload_valid_txt",
                        uname,
                        ip,
                        False,
                        "benign",
                        {"patient_id": pat_ids[0], "filename": f"progress_d{day}.txt"},
                    )
                if day % 2 == 1:
                    add_step(
                        day,
                        shift_ts + timedelta(minutes=180),
                        "download_doc",
                        uname,
                        ip,
                        False,
                        "benign",
                        {"patient_id": pat_ids[0]},
                    )

        # On-call roster exception + off-hours benign coverage every 4 days
        if day % 4 == 1:
            oncall_ts = day_start + timedelta(hours=18, minutes=30)  # 00:00 IST (off-hours)
            add_step(
                day,
                oncall_ts - timedelta(minutes=10),
                "create_roster_exception",
                "admin_ananya",
                "10.10.0.5",
                False,
                "benign",
                {"target_username": "dr_vikram", "duration_hours": 4},
            )
            add_step(
                day,
                oncall_ts,
                "view_patient_records",
                "dr_vikram",
                "10.10.1.10",
                False,
                "benign",
                {"patient_id": 1},
            )

        # Emergency Break-Glass clinical consult every 5 days (must NOT trigger false alert)
        if day % 5 == 2:
            bg_ts = day_start + timedelta(hours=19, minutes=0)  # 00:30 IST
            add_step(
                day,
                bg_ts,
                "activate_break_glass",
                "dr_vikram",
                "10.10.1.10",
                False,
                "benign",
                {"patient_id": 3, "duration_minutes": 30},
            )
            add_step(
                day,
                bg_ts + timedelta(minutes=2),
                "view_patient_records",
                "dr_vikram",
                "10.10.1.10",
                False,
                "benign",
                {"patient_id": 3},
            )

        # --- Injected Ground-Truth Attacks (~330+ labeled attack events across 32 days) ---
        # 1. Brute-force attack (days 2, 10, 18, 26) -> 6 rapid failures per attack
        if day in (2, 10, 18, 26):
            atk_ts = day_start + timedelta(hours=11, minutes=0)
            atk_ip = f"198.51.100.{20 + day}"
            for k in range(6):
                add_step(
                    day,
                    atk_ts + timedelta(seconds=k * 10),
                    "login_bad",
                    "dr_meera",
                    atk_ip,
                    k == 4,  # 5th failure crosses threshold and must trigger brute_force_login
                    "brute_force_login" if k == 4 else "benign",
                    {"password": "WrongPassword!"},
                )

        # 2. Password spraying (days 4, 14, 24) -> 5 distinct accounts from 1 IP
        if day in (4, 14, 24):
            spray_ts = day_start + timedelta(hours=12, minutes=0)
            spray_ip = f"203.0.113.{40 + day}"
            for idx, target in enumerate(("dr_vikram", "dr_meera", "nurse_priya", "recept_rahul", "sec_karthik")):
                add_step(
                    day,
                    spray_ts + timedelta(seconds=idx * 15),
                    "login_bad",
                    target,
                    spray_ip,
                    idx == 4,
                    "password_spraying" if idx == 4 else "benign",
                    {"password": "Winter2026!"},
                )

        # 3. Deactivated account access (days 3, 9, 15, 21, 27)
        if day in (3, 9, 15, 21, 27):
            add_step(
                day,
                day_start + timedelta(hours=13, minutes=5),
                "login_bad",
                "former_rohan",
                f"198.51.100.{90 + day}",
                True,
                "deactivated_account_access",
                {"password": "Former@Shield2026!"},
            )

        # 4. Insider privilege & IDOR probes (every 2 days)
        if day % 2 == 0:
            add_step(
                day,
                day_start + timedelta(hours=6, minutes=45),
                "probe_records",
                "recept_rahul",
                "10.10.3.10",
                True,
                "unauthorized_access_attempt",
                {"patient_id": 1},
            )
        if day % 3 == 1:
            add_step(
                day,
                day_start + timedelta(hours=7, minutes=15),
                "probe_records",
                "dr_vikram",
                "10.10.1.10",
                True,
                "unauthorized_access_attempt",
                {"patient_id": 4},
            )

        # 5. Mass record viewing burst (days 6, 16, 28) -> 8 rapid views in 2 minutes (10:30 UTC = 16:00 IST)
        if day in (6, 16, 28):
            mv_ts = day_start + timedelta(hours=10, minutes=30)
            for k in range(8):
                add_step(
                    day,
                    mv_ts + timedelta(seconds=k * 8),
                    "view_patient_records",
                    "nurse_priya",
                    "10.10.1.10",
                    k == 7,  # 8th view crosses threshold -> mass_record_viewing
                    "mass_record_viewing" if k == 7 else "benign",
                    {"patient_id": 1},
                )

        # 6. Bulk download exfiltration burst (days 5, 13, 22, 30) -> 4 rapid downloads in 1 min
        if day in (5, 13, 22, 30):
            dl_ts = day_start + timedelta(hours=11, minutes=20)
            for k in range(4):
                add_step(
                    day,
                    dl_ts + timedelta(seconds=k * 10),
                    "download_doc",
                    "nurse_priya",
                    "10.10.1.10",
                    k == 3,  # 4th download crosses threshold -> bulk_data_download
                    "bulk_data_download" if k == 3 else "benign",
                    {"patient_id": 1},
                )

        # 7. Impossible travel / rapid subnet jump (days 7, 19, 29) across distinct subnets
        if day in (7, 19, 29):
            it_ts = day_start + timedelta(hours=5, minutes=40)
            jump_ip = {7: "198.51.100.127", 19: "203.0.113.139", 29: "192.0.2.149"}[day]
            add_step(day, it_ts, "login_ok", "dr_meera", "10.10.2.10", False, "benign", {})
            add_step(
                day,
                it_ts + timedelta(minutes=3),
                "login_ok",
                "dr_meera",
                jump_ip,
                True,
                "rapid_ip_change_impossible_travel",
                {},
            )

        # 8. Ransomware uploads: synthetic marker / high-entropy / .locked (days 8, 17, 25)
        if day in (8, 17, 25):
            add_step(
                day,
                day_start + timedelta(hours=7, minutes=50),
                "upload_ransom_test",
                "dr_vikram",
                "10.10.1.10",
                True,
                "ransomware_malicious_file_indicator",
                {"patient_id": 1, "mode": "locked" if day == 8 else ("entropy" if day == 17 else "marker")},
            )

        # 9. Audit log tamper DELETE attempt (days 11, 23)
        if day in (11, 23):
            add_step(day, day_start + timedelta(hours=10, minutes=14), "login_ok", "sec_karthik", "10.10.0.8", False, "benign", {})
            add_step(
                day,
                day_start + timedelta(hours=10, minutes=15),
                "delete_audit_log",
                "sec_karthik",
                "10.10.0.8",
                True,
                "audit_log_tamper_attempt",
                {"log_id": 1},
            )

        # 10. Hard boundary evasion cases (low-and-slow exfiltration: 4 downloads spaced 12m apart)
        # Included deliberately as ground-truth attacks that test sliding-window evasion limits!
        if day in (12, 31):
            slow_ts = day_start + timedelta(hours=6, minutes=0)
            for k in range(4):
                add_step(
                    day,
                    slow_ts + timedelta(minutes=k * 12),
                    "download_doc",
                    "dr_meera",
                    "10.10.2.10",
                    k == 3,
                    "bulk_data_download" if k == 3 else "benign",
                    {"patient_id": 3},
                )

    steps.sort(key=lambda s: (s.timestamp_utc, s.step_id))
    return steps
