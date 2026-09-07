"""change period_cycle and expiration_date to datetime

Revision ID: 986d58b1e425
Revises: e8b30f5ee5ce
Create Date: 2026-09-08 00:36:55.215210

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '986d58b1e425'
down_revision: Union[str, Sequence[str], None] = 'e8b30f5ee5ce'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.execute(
        "ALTER TABLE apis "
        "ALTER COLUMN period_cycle TYPE TIMESTAMPTZ "
        "USING (DATE '0001-01-01' + period_cycle)"
    )
    op.execute(
        "ALTER TABLE apis "
        "ALTER COLUMN expiration_date TYPE TIMESTAMPTZ "
        "USING expiration_date::timestamptz"
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.execute("ALTER TABLE apis ALTER COLUMN expiration_date TYPE DATE")
    op.execute("ALTER TABLE apis ALTER COLUMN period_cycle TYPE TIME")
