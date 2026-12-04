"""Run from repository root: python -m backend.app.create_admin"""
from getpass import getpass
from sqlalchemy import select
from .auth import hasher, audit, UserCreate
from .database import Base, engine, SessionLocal
from .models import User


def main():
    username = input("Administrator username: ").strip()
    password = getpass("Password (12+ characters): ")
    if password != getpass("Confirm password: "):
        raise SystemExit("Passwords do not match.")
    body = UserCreate(username=username, password=password, role="administrator")
    Base.metadata.create_all(engine)
    with SessionLocal() as db:
        if db.scalar(select(User.id).where(User.role == "administrator", User.active == True)):
            raise SystemExit("An active administrator exists. Use administrator user management.")
        user = User(username=body.username, password_hash=hasher.hash(body.password), role=body.role)
        db.add(user)
        db.flush()
        audit(db, user.id, "administrator_bootstrapped")
    print("Administrator created. Sign in through the dashboard.")


if __name__ == "__main__":
    main()
