import hashlib
import secrets
from datetime import datetime
from argon2 import PasswordHasher
from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.orm import Session
from ..database import get_db
from ..models import User, AuthSession, AuditEvent

PERMISSIONS = {
    "viewer": {"read"},
    "soc_analyst": {"read", "operate", "audit"},
    "administrator": {"read", "operate", "audit", "admin"},
}
hasher = PasswordHasher()
dummy_hash = hasher.hash(secrets.token_urlsafe(32))
bearer = HTTPBearer(auto_error=False)
def audit(db, actor_id, action, detail=""):
    db.add(AuditEvent(actor_id=actor_id, action=action, detail=detail))
    db.commit()



def public_user(user):
    return {"id": user.id, "username": user.username, "role": user.role, "active": user.active}



def token_digest(token):
    return hashlib.sha256(token.encode()).hexdigest()



def resolve_token(token, db):
    session = db.get(AuthSession, token_digest(token))
    user = db.get(User, session.user_id) if session and session.expires_at > datetime.utcnow() else None
    if not user or not user.active:
        raise HTTPException(401, "Session is invalid or expired.", headers={"WWW-Authenticate": "Bearer"})
    return user



def current_user(credentials: HTTPAuthorizationCredentials | None = Depends(bearer), db: Session = Depends(get_db)):
    if not credentials:
        raise HTTPException(401, "Sign in required.", headers={"WWW-Authenticate": "Bearer"})
    return resolve_token(credentials.credentials, db)



def require(permission):
    def authorize(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
        if permission not in PERMISSIONS.get(user.role, set()):
            audit(db, user.id, "access_denied", f"{request.method} {request.url.path}")
            raise HTTPException(403, "Your role does not permit this action.")
        if request.method != "GET":
            audit(db, user.id, "action_requested", f"{request.method} {request.url.path}")
        return user
    return authorize
