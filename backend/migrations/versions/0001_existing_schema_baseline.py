"""Create missing SecureScope tables and add legacy account columns.

This baseline is deliberately additive: older installations created tables via
SQLAlchemy metadata, so this migration only creates missing objects.
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect

revision = "0001_existing_schema"
down_revision = None
branch_labels = None
depends_on = None


def _create_table_if_missing(bind, name, *columns, **kwargs):
    if name not in inspect(bind).get_table_names():
        op.create_table(name, *columns, **kwargs)


def _ensure_index(bind, table, name, columns, unique=False):
    indexes = {index["name"] for index in inspect(bind).get_indexes(table)}
    if name not in indexes:
        op.create_index(name, table, columns, unique=unique)


def upgrade():
    bind = op.get_bind()
    _create_table_if_missing(
        bind,
        "users",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("email", sa.String(length=255), nullable=False),
        sa.Column("password_hash", sa.String(length=255), nullable=False),
        sa.Column("role", sa.String(length=40), server_default="owner", nullable=False),
        sa.Column("plan", sa.String(length=40), server_default="Pro", nullable=False),
        sa.Column("email_verified", sa.Boolean(), server_default=sa.true(), nullable=False),
        sa.Column("session_version", sa.Integer(), server_default="0", nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.UniqueConstraint("email", name="uq_users_email"),
    )
    user_columns = {column["name"] for column in inspect(bind).get_columns("users")}
    if "email_verified" not in user_columns:
        op.add_column(
            "users",
            sa.Column("email_verified", sa.Boolean(), server_default=sa.true(), nullable=False),
        )
    if "session_version" not in user_columns:
        op.add_column(
            "users",
            sa.Column("session_version", sa.Integer(), server_default="0", nullable=False),
        )
    _ensure_index(bind, "users", "ix_users_email", ["email"], unique=True)

    _create_table_if_missing(
        bind,
        "audit_logs",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("actor_id", sa.Integer(), nullable=True),
        sa.Column("actor_email", sa.String(length=255), nullable=True),
        sa.Column("action", sa.String(length=80), nullable=False),
        sa.Column("details", sa.String(length=500), server_default="", nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
    )
    _ensure_index(bind, "audit_logs", "ix_audit_logs_actor_id", ["actor_id"])
    _ensure_index(bind, "audit_logs", "ix_audit_logs_action", ["action"])
    _ensure_index(bind, "audit_logs", "ix_audit_logs_created_at", ["created_at"])

    _create_table_if_missing(
        bind,
        "contact_messages",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("email", sa.String(length=255), nullable=False),
        sa.Column("message", sa.Text(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
    )
    _ensure_index(bind, "contact_messages", "ix_contact_messages_email", ["email"])
    _ensure_index(bind, "contact_messages", "ix_contact_messages_created_at", ["created_at"])

    _create_table_if_missing(
        bind,
        "login_attempts",
        sa.Column("key", sa.String(length=64), primary_key=True),
        sa.Column("failure_count", sa.Integer(), server_default="0", nullable=False),
        sa.Column("lockout_count", sa.Integer(), server_default="0", nullable=False),
        sa.Column("window_started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("retry_after", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
    )
    _ensure_index(bind, "login_attempts", "ix_login_attempts_updated_at", ["updated_at"])

    _create_table_if_missing(
        bind,
        "account_tokens",
        sa.Column("token_hash", sa.String(length=64), primary_key=True),
        sa.Column(
            "user_id",
            sa.Integer(),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("purpose", sa.String(length=40), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
    )
    _ensure_index(bind, "account_tokens", "ix_account_tokens_user_id", ["user_id"])
    _ensure_index(bind, "account_tokens", "ix_account_tokens_purpose", ["purpose"])

    _create_table_if_missing(
        bind,
        "scans",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "owner_id",
            sa.Integer(),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("target_url", sa.String(length=2048), nullable=False),
        sa.Column("final_url", sa.String(length=2048), nullable=True),
        sa.Column("scan_type", sa.String(length=40), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False),
        sa.Column("provider", sa.String(length=100), nullable=False),
        sa.Column("http_status", sa.Integer(), nullable=True),
        sa.Column("redirect_count", sa.Integer(), server_default="0", nullable=False),
        sa.Column("failure_reason", sa.String(length=200), nullable=True),
        sa.Column("authorized_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
    )
    _ensure_index(bind, "scans", "ix_scans_owner_id", ["owner_id"])
    _ensure_index(bind, "scans", "ix_scans_status", ["status"])
    _ensure_index(bind, "scans", "ix_scans_created_at", ["created_at"])

    _create_table_if_missing(
        bind,
        "scan_findings",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "scan_id",
            sa.Integer(),
            sa.ForeignKey("scans.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("severity", sa.String(length=20), nullable=False),
        sa.Column("category", sa.String(length=60), nullable=False),
        sa.Column("title", sa.String(length=180), nullable=False),
        sa.Column("evidence", sa.Text(), nullable=False),
        sa.Column("recommendation", sa.Text(), nullable=False),
        sa.Column("source", sa.String(length=100), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
    )
    _ensure_index(bind, "scan_findings", "ix_scan_findings_scan_id", ["scan_id"])
    _ensure_index(bind, "scan_findings", "ix_scan_findings_severity", ["severity"])
    _ensure_index(bind, "scan_findings", "ix_scan_findings_created_at", ["created_at"])


def downgrade():
    raise RuntimeError(
        "This legacy-compatible baseline cannot be reversed safely; restore a database backup instead."
    )
