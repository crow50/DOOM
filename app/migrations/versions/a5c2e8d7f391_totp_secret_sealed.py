"""Add the sealed second-factor seed column (#65).

The seed used to be stored in plain text in ``users.totp_secret``. This adds
``totp_secret_enc``, which holds it sealed with a key that is not in the database
(doom.security.secretbox). The migration only adds the column: it has no key.
``flask db-deploy`` seals every existing seed straight afterwards (``flask
totp-reencrypt``) and empties the plain column, and the application reads the
plain column only until then.

The plain column is left in place on purpose, empty, so a rollback to the
previous release finds the schema it expects. A later migration drops it.
Rolling the application back does not bring the seeds back: they exist only
sealed, so restore the ``make backup`` taken before the upgrade, or have the
affected users enrol again (``flask reset-totp``).
"""

import sqlalchemy as sa
from alembic import op

revision = "a5c2e8d7f391"
down_revision = "d1f6b8c3a945"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("users", sa.Column("totp_secret_enc", sa.String(length=160), nullable=True))


def downgrade() -> None:
    op.drop_column("users", "totp_secret_enc")
