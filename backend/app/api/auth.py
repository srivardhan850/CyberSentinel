import secrets
from datetime import datetime, timedelta
from argon2.exceptions import VerificationError, InvalidHashError
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select, delete
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from ..database import get_db
from ..models import User, AuthSession, AuditEvent
from ..schemas.auth import Login, UserCreate, UserUpdate
from ..security.auth import audit, public_user, token_digest, current_user, require, hasher, dummy_hash, bearer

router = APIRouter(prefix="/api", tags=["authentication"])

@router.post("/auth/login")
def login(body: Login, db: Session = Depends(get_db)):
    # Persisted per-account throttling, including attempts for nonexistent users.
    cutoff = datetime.utcnow() - timedelta(minutes=5)
    attempts = db.scalars(select(AuditEvent).where(AuditEvent.action == "login_failed", AuditEvent.detail == body.username, AuditEvent.created_at > cutoff).limit(5)).all()
    if len(attempts) >= 5:
        raise HTTPException(429, "Too many attempts. Try again in five minutes.")
    user = db.scalar(select(User).where(User.username == body.username))
    try:
        hasher.verify(user.password_hash if user else dummy_hash, body.password)
        valid = bool(user and user.active)
    except (VerificationError, InvalidHashError):
        valid = False
    if not valid:
        audit(db, None, "login_failed", body.username)
        raise HTTPException(401, "Invalid username or password.")
    if hasher.check_needs_rehash(user.password_hash):
        user.password_hash = hasher.hash(body.password)
    token = secrets.token_urlsafe(32)
    db.add(AuthSession(token_hash=token_digest(token), user_id=user.id, expires_at=datetime.utcnow() + timedelta(hours=8)))
    audit(db, user.id, "login")
    return {"access_token": token, "token_type": "bearer", "expires_in": 28800, "user": public_user(user)}



@router.get("/auth/me")
def me(user: User = Depends(current_user)):
    return public_user(user)



@router.post("/auth/logout")
def logout(user: User = Depends(current_user), credentials=Depends(bearer), db: Session = Depends(get_db)):
    db.execute(delete(AuthSession).where(AuthSession.token_hash == token_digest(credentials.credentials)))
    audit(db, user.id, "logout")
    return {"ok": True}



@router.get("/users")
def users(user=Depends(require("admin")), db: Session = Depends(get_db)):
    return [public_user(row) for row in db.scalars(select(User)).all()]



@router.post("/users", status_code=201)
def create_user(body: UserCreate, user=Depends(require("admin")), db: Session = Depends(get_db)):
    record = User(username=body.username, password_hash=hasher.hash(body.password), role=body.role)
    db.add(record)
    try:
        db.flush()
        audit(db, user.id, "user_created", body.username)
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "Username already exists.")
    return public_user(record)



@router.post("/users/{user_id}")
def update_user(user_id: int, body: UserUpdate, user=Depends(require("admin")), db: Session = Depends(get_db)):
    record = db.get(User, user_id)
    if not record:
        raise HTTPException(404, "User not found.")
    if record.id == user.id:
        raise HTTPException(400, "Use another administrator to change your own role or active status.")
    record.role, record.active = body.role, body.active
    db.execute(delete(AuthSession).where(AuthSession.user_id == record.id))
    audit(db, user.id, "user_updated", str(record.id))
    return public_user(record)



@router.get("/audit")
def audit_history(q: str | None=Query(None,max_length=200), action: str | None=Query(None,max_length=100), offset: int=Query(0,ge=0), limit: int=Query(50,ge=1,le=200), user=Depends(require("audit")), db: Session = Depends(get_db)):
    query = select(AuditEvent)
    if user.role != "administrator":
        query = query.where(AuditEvent.actor_id == user.id)
    if action:
        query=query.where(AuditEvent.action==action)
    if q:
        escaped=q.replace("\\","\\\\").replace("%","\\%").replace("_","\\_")
        query=query.where(AuditEvent.detail.ilike("%"+escaped+"%",escape="\\") | AuditEvent.action.ilike("%"+escaped+"%",escape="\\"))
    return [{"id": row.id, "actor_id": row.actor_id, "action": row.action, "detail": row.detail, "created_at": row.created_at} for row in db.scalars(query.order_by(AuditEvent.id.desc()).offset(offset).limit(limit)).all()]
