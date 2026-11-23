import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from sqlalchemy import create_engine, inspect, text


class DatabaseMigrationTests(unittest.TestCase):
    def test_existing_account_database_is_upgraded_additively(self):
        repository = Path(__file__).resolve().parents[2]
        with tempfile.TemporaryDirectory(prefix="securescope-migration-") as directory:
            database_path = Path(directory) / "legacy.db"
            database_url = f"sqlite:///{database_path.as_posix()}"
            legacy_engine = create_engine(database_url)
            with legacy_engine.begin() as connection:
                connection.exec_driver_sql(
                    """
                    CREATE TABLE users (
                        id INTEGER PRIMARY KEY,
                        name VARCHAR(120) NOT NULL,
                        email VARCHAR(255) NOT NULL UNIQUE,
                        password_hash VARCHAR(255) NOT NULL,
                        role VARCHAR(40) NOT NULL DEFAULT 'owner',
                        plan VARCHAR(40) NOT NULL DEFAULT 'Pro',
                        created_at DATETIME NOT NULL
                    )
                    """
                )
                connection.exec_driver_sql(
                    "INSERT INTO users (id, name, email, password_hash, created_at) "
                    "VALUES (1, 'Existing User', 'existing@example.com', 'hash', CURRENT_TIMESTAMP)"
                )
            legacy_engine.dispose()

            environment = os.environ.copy()
            environment["DATABASE_URL"] = database_url
            result = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "alembic",
                    "-c",
                    str(repository / "backend" / "alembic.ini"),
                    "upgrade",
                    "head",
                ],
                cwd=repository,
                env=environment,
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

            engine = create_engine(database_url)
            try:
                tables = set(inspect(engine).get_table_names())
                self.assertTrue({"scans", "scan_findings", "login_attempts", "account_tokens"} <= tables)
                user_columns = {column["name"] for column in inspect(engine).get_columns("users")}
                self.assertTrue({"email_verified", "session_version"} <= user_columns)
                with engine.connect() as connection:
                    row = connection.execute(
                        text("SELECT name, email_verified, session_version FROM users WHERE id = 1")
                    ).one()
                self.assertEqual(row.name, "Existing User")
                self.assertTrue(row.email_verified)
                self.assertEqual(row.session_version, 0)
            finally:
                engine.dispose()
