"""Module 7: Administrator-Only Isolated Backup & Safe Recovery APIs."""

from typing import List

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.api.deps import get_current_session, get_request_id, require_roles
from app.core.database import get_db
from app.models import Backup, User, UserSession
from app.schemas.security import BackupCreateRequest, BackupOut, BackupVersionOut, RestoreResponse
from app.services.backup_service import (
    create_backup_snapshot,
    restore_backup_version,
    verify_backup_version,
)

router = APIRouter(prefix="/backups", tags=["Backup & Recovery"])


def _to_version_out(v) -> BackupVersionOut:
    return BackupVersionOut(
        id=v.id,
        backup_id=v.backup_id,
        version_label=v.version_label,
        archive_filename=v.archive_filename,
        sha256_checksum=v.sha256_checksum,
        record_count=v.record_count,
        document_count=v.document_count,
        is_encrypted=v.is_encrypted,
        verification_status=v.verification_status,
        verified_at=v.verified_at,
        created_at=v.created_at,
    )


@router.get("", response_model=List[BackupOut])
def list_backups(
    _admin: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    rows = db.scalars(
        select(Backup).options(joinedload(Backup.versions)).order_by(Backup.created_at.desc())
    ).unique().all()
    return [
        BackupOut(
            id=b.id,
            backup_uid=b.backup_uid,
            storage_root=b.storage_root,
            notes=b.notes,
            created_at=b.created_at,
            versions=[_to_version_out(v) for v in sorted(b.versions, key=lambda x: x.created_at, reverse=True)],
        )
        for b in rows
    ]


@router.post("", response_model=BackupVersionOut, status_code=status.HTTP_201_CREATED)
def create_backup(
    payload: BackupCreateRequest,
    request: Request,
    admin: User = Depends(require_roles("admin")),
    session: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
):
    version = create_backup_snapshot(
        db,
        user_id=admin.id,
        notes=payload.notes,
        request_id=get_request_id(request),
        session_id=session.token_jti,
    )
    return _to_version_out(version)


@router.post("/{version_id}/verify", response_model=BackupVersionOut)
def verify_backup(
    version_id: int,
    request: Request,
    admin: User = Depends(require_roles("admin")),
    session: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
):
    try:
        version, _manifest = verify_backup_version(
            db,
            version_id=version_id,
            user_id=admin.id,
            request_id=get_request_id(request),
            session_id=session.token_jti,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    return _to_version_out(version)


@router.post("/{version_id}/restore", response_model=RestoreResponse)
def restore_backup(
    version_id: int,
    request: Request,
    admin: User = Depends(require_roles("admin")),
    session: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
):
    try:
        result = restore_backup_version(
            db,
            version_id=version_id,
            user_id=admin.id,
            request_id=get_request_id(request),
            session_id=session.token_jti,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    return RestoreResponse(**result)
