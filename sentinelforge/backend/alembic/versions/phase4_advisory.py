"""Add nullable OSV advisory metadata without rewriting prior findings."""
from alembic import op
import sqlalchemy as sa
from app.db_types import PortableJSON

revision = "phase4_advisory"
down_revision = "phase3_scan_fields"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("findings", sa.Column("advisory", PortableJSON(), nullable=True))


def downgrade():
    with op.batch_alter_table("findings") as batch:
        batch.drop_column("advisory")
