"""User, Role, Department, and Security Policy Management APIs."""

from typing import List

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.api.deps import get_current_session, get_request_id, require_roles
from app.core.database import get_db
from app.core.security import hash_password
from app.models import Department, LoginLockout, Role, SecurityPolicy, User, UserSession
from app.schemas.users import (
    DepartmentOut,
    PolicyOut,
    PolicyUpdate,
    RoleOut,
    UserCreate,
    UserOut,
    UserUpdate,
)
from app.services.audit_service import write_audit_log

router = APIRouter(tags=["Users & Policies"])


def _to_user_out(u: User) -> UserOut:
    return UserOut(
        id=u.id,
        username=u.username,
        email=u.email,
        full_name=u.full_name,
        role=u.role.name,
        department_code=u.department.code,
        department_name=u.department.name,
        is_active=u.is_active,
        mfa_enabled=u.mfa_enabled,
        failed_login_count=u.failed_login_count,
        locked_until=u.locked_until,
        work_start_hour=u.work_start_hour,
        work_end_hour=u.work_end_hour,
        created_at=u.created_at,
    )


@router.get("/roles", response_model=List[RoleOut])
def list_roles(
    _user: User = Depends(require_roles("admin", "security_officer")),
    db: Session = Depends(get_db),
):
    roles = db.scalars(select(Role).order_by(Role.id.asc())).all()
    return [RoleOut(id=r.id, name=r.name, description=r.description) for r in roles]


@router.get("/departments", response_model=List[DepartmentOut])
def list_departments(
    _user: User = Depends(require_roles("admin", "security_officer", "receptionist", "doctor", "nurse")),
    db: Session = Depends(get_db),
):
    depts = db.scalars(select(Department).order_by(Department.id.asc())).all()
    return [DepartmentOut(id=d.id, code=d.code, name=d.name, is_clinical=d.is_clinical) for d in depts]


@router.get("/users", response_model=List[UserOut])
def list_users(
    _user: User = Depends(require_roles("admin", "security_officer", "receptionist", "doctor")),
    db: Session = Depends(get_db),
):
    users = db.scalars(
        select(User).options(joinedload(User.role), joinedload(User.department)).order_by(User.id.asc())
    ).all()
    return [_to_user_out(u) for u in users]


@router.post("/users", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def create_user(
    payload: UserCreate,
    request: Request,
    admin: User = Depends(require_roles("admin")),
    session: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
):
    if db.scalar(select(User).where((User.username == payload.username) | (User.email == payload.email))):
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Username or email already exists.")

    role = db.scalar(select(Role).where(Role.name == payload.role_name))
    dept = db.scalar(select(Department).where(Department.code == payload.department_code))
    if not role or not dept:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid role or department code.")

    user = User(
        username=payload.username,
        email=payload.email,
        full_name=payload.full_name,
        password_hash=hash_password(payload.password),
        role_id=role.id,
        department_id=dept.id,
        is_active=True,
        work_start_hour=payload.work_start_hour,
        work_end_hour=payload.work_end_hour,
    )
    db.add(user)
    db.flush()

    write_audit_log(
        db,
        user_id=admin.id,
        action="user.create",
        resource_type="user",
        resource_id=str(user.id),
        result="success",
        session_id=session.token_jti,
        request_id=get_request_id(request),
        details={"username": user.username, "role": role.name, "department": dept.code},
    )
    db.commit()
    created = db.scalar(
        select(User).options(joinedload(User.role), joinedload(User.department)).where(User.id == user.id)
    )
    assert created is not None
    return _to_user_out(created)


@router.patch("/users/{user_id}", response_model=UserOut)
def update_user(
    user_id: int,
    payload: UserUpdate,
    request: Request,
    admin: User = Depends(require_roles("admin")),
    session: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
):
    target = db.scalar(
        select(User).options(joinedload(User.role), joinedload(User.department)).where(User.id == user_id)
    )
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")

    changes: dict[str, object] = {}
    if payload.full_name is not None:
        target.full_name = payload.full_name
        changes["full_name"] = payload.full_name
    if payload.role_name is not None:
        role = db.scalar(select(Role).where(Role.name == payload.role_name))
        if not role:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid role.")
        target.role_id = role.id
        changes["role"] = role.name
    if payload.department_code is not None:
        dept = db.scalar(select(Department).where(Department.code == payload.department_code))
        if not dept:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid department.")
        target.department_id = dept.id
        changes["department"] = dept.code
    if payload.is_active is not None:
        target.is_active = payload.is_active
        changes["is_active"] = payload.is_active
    if payload.work_start_hour is not None:
        target.work_start_hour = payload.work_start_hour
    if payload.work_end_hour is not None:
        target.work_end_hour = payload.work_end_hour

    write_audit_log(
        db,
        user_id=admin.id,
        action="user.update",
        resource_type="user",
        resource_id=str(target.id),
        result="success",
        session_id=session.token_jti,
        request_id=get_request_id(request),
        details=changes,
    )
    db.commit()
    updated = db.scalar(
        select(User).options(joinedload(User.role), joinedload(User.department)).where(User.id == user_id)
    )
    assert updated is not None
    return _to_user_out(updated)


@router.post("/users/{user_id}/unlock", response_model=UserOut)
def unlock_user(
    user_id: int,
    request: Request,
    admin: User = Depends(require_roles("admin")),
    session: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
):
    target = db.scalar(
        select(User).options(joinedload(User.role), joinedload(User.department)).where(User.id == user_id)
    )
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")
    target.failed_login_count = 0
    target.locked_until = None
    for lo in db.scalars(select(LoginLockout).where(LoginLockout.username == target.username)).all():
        lo.failed_count = 0
        lo.lockout_level = 0
        lo.locked_until = None
    write_audit_log(
        db,
        user_id=admin.id,
        action="user.unlock",
        resource_type="user",
        resource_id=str(target.id),
        result="success",
        session_id=session.token_jti,
        request_id=get_request_id(request),
    )
    db.commit()
    db.refresh(target)
    return _to_user_out(target)


@router.get("/policies", response_model=List[PolicyOut])
def list_policies(
    _user: User = Depends(require_roles("admin", "security_officer")),
    db: Session = Depends(get_db),
):
    rows = db.scalars(select(SecurityPolicy).order_by(SecurityPolicy.id.asc())).all()
    return [
        PolicyOut(id=p.id, key=p.key, value=p.value, description=p.description, updated_at=p.updated_at)
        for p in rows
    ]


@router.patch("/policies/{policy_key}", response_model=PolicyOut)
def update_policy(
    policy_key: str,
    payload: PolicyUpdate,
    request: Request,
    admin: User = Depends(require_roles("admin")),
    session: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
):
    policy = db.scalar(select(SecurityPolicy).where(SecurityPolicy.key == policy_key))
    if not policy:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Security policy not found.")
    old_val = policy.value
    policy.value = payload.value.strip()
    policy.updated_by = admin.id
    write_audit_log(
        db,
        user_id=admin.id,
        action="policy.update",
        resource_type="security_policy",
        resource_id=policy.key,
        result="success",
        session_id=session.token_jti,
        request_id=get_request_id(request),
        details={"old_value": old_val, "new_value": policy.value},
    )
    db.commit()
    db.refresh(policy)
    return PolicyOut(
        id=policy.id,
        key=policy.key,
        value=policy.value,
        description=policy.description,
        updated_at=policy.updated_at,
    )
