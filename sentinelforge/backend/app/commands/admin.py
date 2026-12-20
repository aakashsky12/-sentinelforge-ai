"""Promote an existing account to administrator from the trusted host only."""
import argparse
from app.database import SessionLocal
from app.models.user import Role, User
from app.audit.service import record_audit_event
from app.models import *  # register model relationships


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("email")
    args = parser.parse_args()
    with SessionLocal() as db:
        user = db.query(User).filter_by(email=args.email).first()
        role = db.query(Role).filter_by(name="ADMIN").first()
        if not user or not role:
            parser.error("Register the account and migrate the database first.")
        user.role_id = role.id
        record_audit_event(db,user_id=user.id,action="admin.bootstrap",entity_type="user",entity_id=user.id)
        db.commit()
    print("Existing account promoted to ADMIN. Sign in again.")


if __name__ == "__main__":
    main()
