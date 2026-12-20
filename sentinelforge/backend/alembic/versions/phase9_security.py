"""Session rotation, email uniqueness and duplicate job protection."""
from datetime import datetime, timezone
import re

from alembic import op
import sqlalchemy as sa
from app.db_types import GUID

revision = "phase9_security"
down_revision = "phase4_advisory"
branch_labels = None
depends_on = None

def upgrade():
    conn = op.get_bind()
    # Never merge or delete accounts. An operator must resolve an existing
    # ambiguous email before enforcing case-insensitive uniqueness.
    duplicates = conn.execute(sa.text("SELECT COUNT(*) FROM (SELECT lower(email) AS email_key FROM users GROUP BY lower(email) HAVING COUNT(*) > 1) AS duplicate_emails")).scalar_one()
    if duplicates:
        raise RuntimeError("Case-insensitive duplicate user emails exist. Back up the database and resolve those account identities before migration.")
    op.create_index("uq_users_email_lower", "users", [sa.text("lower(email)")], unique=True)
    op.create_table("auth_sessions",
        sa.Column("id", GUID(), primary_key=True),
        sa.Column("user_id", GUID(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("refresh_jti", GUID(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_auth_sessions_user_id", "auth_sessions", ["user_id"])
    op.create_index("ix_auth_sessions_expires_at", "auth_sessions", ["expires_at"])
    op.add_column("repositories", sa.Column("canonical_key", sa.String(500), nullable=True))
    # Leave historical duplicates intact, give one record the canonical identity
    # so future connections cannot duplicate it. Demo records have no identity.
    repositories=sa.table("repositories",sa.column("id",GUID()),sa.column("project_id",GUID()),sa.column("url",sa.String()),sa.column("provider",sa.String()),sa.column("canonical_key",sa.String()))
    seen=set()
    pattern=re.compile(r"^https?://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$",re.I)
    for row in conn.execute(sa.select(repositories).where(repositories.c.provider=="github").order_by(repositories.c.id)).mappings().all():
        match=pattern.fullmatch(row["url"].strip())
        if not match: continue
        key="/".join(match.groups()).lower()
        pair=(row["project_id"],key)
        if pair in seen: continue
        seen.add(pair)
        conn.execute(repositories.update().where(repositories.c.id==row["id"]).values(canonical_key=key))
    op.create_index("uq_repo_project_key","repositories",["project_id","canonical_key"],unique=True)
    # Stop the old worker before this migration. Preserve all scan records;
    # mark redundant queued/running jobs failed instead of deleting history.
    scans=sa.table("scans",sa.column("id",GUID()),sa.column("branch_id",GUID()),sa.column("status",sa.String()),sa.column("created_at",sa.DateTime()),sa.column("finished_at",sa.DateTime(timezone=True)),sa.column("error_message",sa.String()))
    seen=set()
    for row in conn.execute(sa.select(scans).where(scans.c.status.in_(["PENDING","RUNNING"])).order_by(scans.c.created_at,scans.c.id)).mappings().all():
        if row["branch_id"] in seen:
            conn.execute(scans.update().where(scans.c.id==row["id"]).values(status="FAILED",finished_at=datetime.now(timezone.utc),error_message="Duplicate active job retired during security upgrade."))
        else:
            seen.add(row["branch_id"])
    where=sa.text("status IN ('PENDING', 'RUNNING')")
    op.create_index("uq_scans_active_branch","scans",["branch_id"],unique=True,sqlite_where=where,postgresql_where=where)

def downgrade():
    op.drop_index("uq_scans_active_branch",table_name="scans")
    op.drop_index("uq_repo_project_key",table_name="repositories")
    with op.batch_alter_table("repositories") as batch:
        batch.drop_column("canonical_key")
    op.drop_index("ix_auth_sessions_user_id",table_name="auth_sessions")
    op.drop_index("ix_auth_sessions_expires_at",table_name="auth_sessions")
    op.drop_table("auth_sessions")
    op.drop_index("uq_users_email_lower",table_name="users")
