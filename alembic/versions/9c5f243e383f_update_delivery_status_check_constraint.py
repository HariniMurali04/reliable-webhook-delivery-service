"""update delivery status check constraint

Revision ID: 9c5f243e383f
Revises: c83bdbca305d
Create Date: 2026-12-01 11:51:07.576985

"""
from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '9c5f243e383f'
down_revision: str | None = 'c83bdbca305d'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.drop_constraint("ck_deliveries_status", "deliveries", type_="check")
    op.create_check_constraint(
        "ck_deliveries_status",
        "deliveries",
        "status IN ('pending', 'in_progress', 'succeeded', 'retrying', 'failed', 'dead_letter')",
    )


def downgrade() -> None:
    op.drop_constraint("ck_deliveries_status", "deliveries", type_="check")
    op.create_check_constraint(
        "ck_deliveries_status",
        "deliveries",
        "status IN ('pending', 'processing', 'delivered', 'retrying', 'dead_letter')",
    )
