from alembic import op
import sqlalchemy as sa
from app.db_types import PortableJSON
revision = 'phase3_scan_fields'
down_revision = '8923e2a8c093'
branch_labels = None
depends_on = None

def upgrade():
    op.add_column('scans', sa.Column('commit_sha', sa.String(40)))
    op.add_column('scans', sa.Column('error_message', sa.String(500)))
    op.add_column('scans', sa.Column('summary', PortableJSON()))
    op.add_column('findings', sa.Column('rule_id', sa.String(100)))
    op.add_column('findings', sa.Column('fingerprint', sa.String(64)))

def downgrade():
    for table, columns in [('findings',['fingerprint','rule_id']),('scans',['summary','error_message','commit_sha'])]:
        with op.batch_alter_table(table) as batch:
            for column in columns:
                batch.drop_column(column)
