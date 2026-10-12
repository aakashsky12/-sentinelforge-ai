"""seed roles

Revision ID: 8923e2a8c093
Revises: 8f32597d6dc1
Create Date: 2026-09-01 06:49:32.508493

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '8923e2a8c093'
down_revision: Union[str, None] = '8f32597d6dc1'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


roles_table = sa.table("roles", sa.column("id", sa.Integer), sa.column("name", sa.String))

ROLE_NAMES = ["ADMIN", "SECURITY_ANALYST", "DEVELOPER", "PROJECT_MANAGER"]


def upgrade() -> None:
    op.bulk_insert(roles_table, [{"name": name} for name in ROLE_NAMES])


def downgrade() -> None:
    conn = op.get_bind()
    conn.execute(roles_table.delete().where(roles_table.c.name.in_(ROLE_NAMES)))
