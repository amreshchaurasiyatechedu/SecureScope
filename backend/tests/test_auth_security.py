import atexit
import os
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch


_database_dir = tempfile.TemporaryDirectory(prefix="securescope-auth-")
_database_path = Path(_database_dir.name) / "auth-tests.db"
os.environ.update(
    {
        "APP_ENV": "test",
        "JWT_SECRET": "test-secret-with-more-than-thirty-two-characters",
        "DATABASE_URL": f"sqlite:///{_database_path.as_posix()}",
        "LOGIN_MAX_FAILURES": "3",
        "LOGIN_LOCKOUT_SECONDS": "1",
        "LOGIN_MAX_LOCKOUT_SECONDS": "2",
        "LOGIN_WINDOW_SECONDS": "30",
        "LOGIN_IP_MAX_FAILURES": "3",
        "LOGIN_ACCOUNT_DELAY_AFTER": "100",
    }
)
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fastapi.testclient import TestClient

from app import main
from app.database import SessionLocal
from app.models import AccountToken, AuditLog, LoginAttempt, Scan, ScanFinding, User


def _cleanup_test_database():
    main.engine.dispose()
    _database_dir.cleanup()


atexit.register(_cleanup_test_database)


class AuthenticationSecurityTests(unittest.TestCase):
    def setUp(self):
        db = SessionLocal()
        db.query(ScanFinding).delete()
        db.query(Scan).delete()
        db.query(AccountToken).delete()
        db.query(LoginAttempt).delete()
        db.query(AuditLog).delete()
        db.query(User).delete()
        db.add(
            User(
                name="Test User",
                email="person@example.com",
                password_hash=User.hash_password("correct horse battery"),
                email_verified=True,
            )
        )
        db.commit()
        db.close()
        self.client = TestClient(main.app)
        csrf = self.client.get("/api/auth/csrf").json()["csrf_token"]
        self.headers = {"X-CSRF-Token": csrf}

    def test_api_root_and_health_are_available(self):
        root = self.client.get("/")
        self.assertEqual(root.status_code, 200)
        self.assertEqual(root.json()["name"], "SecureScope API")
        self.assertEqual(root.json()["status"], "running")
        self.assertEqual(root.json()["docs"], "/docs")

        health = self.client.get("/api/health")
        self.assertEqual(health.status_code, 200)
        self.assertEqual(health.json(), {
            "status": "healthy",
            "database": "connected",
        })

    def tearDown(self):
        self.client.close()

    def login(self, email="person@example.com", password="wrong-password", headers=None):
        return self.client.post(
            "/api/auth/login",
            json={"email": email, "password": password},
            headers=self.headers if headers is None else headers,
        )

    def authenticated_client(self, email="person@example.com"):
        client = TestClient(main.app)
        csrf = client.get("/api/auth/csrf").json()["csrf_token"]
        response = client.post(
            "/api/auth/login",
            json={"email": email, "password": "correct horse battery"},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(response.status_code, 200)
        return client, {"X-CSRF-Token": csrf}

    def test_unknown_and_wrong_password_use_same_generic_error(self):
        unknown = self.login("unknown@example.org")
        existing = self.login()
        self.assertEqual(unknown.status_code, 401)
        self.assertEqual(existing.status_code, 401)
        self.assertEqual(unknown.json(), existing.json())

    def test_third_failure_enforces_server_cooldown_then_success_resets(self):
        self.assertEqual(self.login().status_code, 401)
        self.assertEqual(self.login().status_code, 401)
        locked = self.login()
        self.assertEqual(locked.status_code, 429)
        self.assertGreater(locked.json()["retry_after_seconds"], 0)
        self.assertEqual(self.login().status_code, 429)

        time.sleep(1.1)
        valid = self.login(password="correct horse battery")
        self.assertEqual(valid.status_code, 200)
        self.assertIn("httponly", valid.headers["set-cookie"].lower())
        self.assertNotIn("token", valid.json())

        self.assertEqual(self.login().status_code, 401)
        self.assertEqual(self.login().status_code, 401)
        self.assertEqual(self.login().status_code, 429)

    def test_login_requires_csrf_token(self):
        response = self.login(headers={})
        self.assertEqual(response.status_code, 403)

    def test_ip_threshold_applies_across_different_account_identifiers(self):
        self.assertEqual(self.login("first@example.org").status_code, 401)
        self.assertEqual(self.login("second@example.org").status_code, 401)
        locked = self.login("third@example.org")
        self.assertEqual(locked.status_code, 429)
        self.assertGreater(locked.json()["retry_after_seconds"], 0)

    def test_password_reset_code_is_single_use_and_preserves_login_throttle(self):
        sent_codes = []
        with patch.object(main, "EMAIL_CONFIGURED", True), patch.object(
            main, "send_account_code", side_effect=lambda user, purpose, code: sent_codes.append(code)
        ):
            requested = self.client.post(
                "/api/auth/password-reset/request",
                json={"email": "person@example.com"},
                headers=self.headers,
            )
        self.assertEqual(requested.status_code, 202)
        self.assertEqual(len(sent_codes), 1)

        db = SessionLocal()
        try:
            db.add(
                LoginAttempt(
                    key=main.make_rate_key("login-pair", "person@example.com\0unknown"),
                    failure_count=1,
                    lockout_count=0,
                    window_started_at=main.utcnow(),
                )
            )
            db.commit()
        finally:
            db.close()

        reset_payload = {"code": sent_codes[0], "password": "a new secure password"}
        completed = self.client.post(
            "/api/auth/password-reset/complete",
            json=reset_payload,
            headers=self.headers,
        )
        self.assertEqual(completed.status_code, 200)
        reused = self.client.post(
            "/api/auth/password-reset/complete",
            json=reset_payload,
            headers=self.headers,
        )
        self.assertEqual(reused.status_code, 400)

        db = SessionLocal()
        try:
            self.assertIsNotNone(
                db.get(LoginAttempt, main.make_rate_key("login-pair", "person@example.com\0unknown"))
            )
        finally:
            db.close()

    def test_configured_email_verification_gates_login(self):
        sent_codes = []
        with patch.object(main, "EMAIL_CONFIGURED", True), patch.object(
            main, "send_account_code", side_effect=lambda user, purpose, code: sent_codes.append(code)
        ):
            registered = self.client.post(
                "/api/auth/register",
                json={
                    "name": "Verified User",
                    "email": "verified@example.com",
                    "password": "a secure password",
                },
                headers=self.headers,
            )
        self.assertEqual(registered.status_code, 201)
        self.assertTrue(registered.json()["email_verification_required"])
        self.assertEqual(
            self.login("verified@example.com", "a secure password").status_code,
            403,
        )
        verified = self.client.post(
            "/api/auth/verify-email",
            json={"code": sent_codes[0]},
            headers=self.headers,
        )
        self.assertEqual(verified.status_code, 200)
        self.assertEqual(
            self.login("verified@example.com", "a secure password").status_code,
            200,
        )

    def test_expired_password_reset_code_is_rejected(self):
        sent_codes = []
        with patch.object(main, "EMAIL_CONFIGURED", True), patch.object(
            main, "send_account_code", side_effect=lambda user, purpose, code: sent_codes.append(code)
        ):
            self.client.post(
                "/api/auth/password-reset/request",
                json={"email": "person@example.com"},
                headers=self.headers,
            )
        db = SessionLocal()
        try:
            token = db.query(AccountToken).first()
            token.expires_at = main.utcnow() - main.timedelta(seconds=1)
            db.commit()
        finally:
            db.close()
        response = self.client.post(
            "/api/auth/password-reset/complete",
            json={"code": sent_codes[0], "password": "a new secure password"},
            headers=self.headers,
        )
        self.assertEqual(response.status_code, 400)

    def test_logout_and_session_version_revocation(self):
        login = self.login(password="correct horse battery")
        self.assertEqual(login.status_code, 200)
        second_client = TestClient(main.app)
        second_csrf = second_client.get("/api/auth/csrf").json()["csrf_token"]
        second_login = second_client.post(
            "/api/auth/login",
            json={"email": "person@example.com", "password": "correct horse battery"},
            headers={"X-CSRF-Token": second_csrf},
        )
        self.assertEqual(second_login.status_code, 200)

        changed = self.client.post(
            "/api/auth/password/change",
            json={
                "current_password": "correct horse battery",
                "new_password": "another secure password",
            },
            headers=self.headers,
        )
        self.assertEqual(changed.status_code, 200)
        self.assertEqual(second_client.get("/api/auth/me").status_code, 401)
        signed_out = self.client.post("/api/auth/logout", headers=self.headers)
        self.assertEqual(signed_out.status_code, 204)
        second_client.close()

    def test_parallel_failures_are_counted_without_lost_updates(self):
        key = "parallel-test"

        def record_failure(_):
            db = SessionLocal()
            try:
                main.increment_attempt(
                    db,
                    key,
                    threshold=100,
                    window_seconds=30,
                    base_lockout_seconds=1,
                    max_lockout_seconds=2,
                )
            finally:
                db.close()

        with ThreadPoolExecutor(max_workers=8) as executor:
            list(executor.map(record_failure, range(16)))

        db = SessionLocal()
        try:
            attempt = db.get(LoginAttempt, key)
            self.assertEqual(attempt.failure_count, 16)
        finally:
            db.close()

    def test_scan_url_validation_rejects_unsafe_inputs(self):
        self.assertEqual(
            main.validate_scan_url("https://example.com/security"),
            "https://example.com/security",
        )
        for target in (
            "http://127.0.0.1/",
            "http://[::1]/",
            "http://localhost/",
            "https://example.com:8443/",
            "https://user:pass@example.com/",
            "https://example.com/?token=secret",
            "https://example.com/#fragment",
        ):
            with self.subTest(target=target), self.assertRaises(ValueError):
                main.validate_scan_url(target)

    def test_dns_resolution_blocks_private_addresses(self):
        class PrivateResolver:
            def __init__(self, configure=True):
                pass

            def resolve(self, qname, record_type, lifetime, search):
                return ["127.0.0.1"]

        with patch.object(main.dns.resolver, "Resolver", PrivateResolver):
            with self.assertRaises(main.ScanCheckError):
                main.resolve_public_addresses("example.com", time.monotonic() + 2)

    def test_passive_check_uses_one_head_request_and_reports_observed_headers(self):
        calls = []

        class Response:
            status = 200

            def getheaders(self):
                return [
                    ("Strict-Transport-Security", "max-age=31536000"),
                    ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
                    ("X-Content-Type-Options", "nosniff"),
                    ("Referrer-Policy", "no-referrer"),
                    ("Permissions-Policy", "camera=()"),
                    ("X-Frame-Options", "DENY"),
                ]

        class Connection:
            def __init__(self, host, address, port, timeout):
                calls.append(("connect", host, address, port))

            def request(self, method, path, headers):
                calls.append((method, path))

            def getresponse(self):
                return Response()

            def close(self):
                pass

        with patch.object(main, "resolve_public_addresses", return_value=["93.184.216.34"]), patch.object(
            main, "PinnedHTTPSConnection", Connection
        ):
            result = main.perform_passive_scan("https://example.com/")
        self.assertEqual(calls[0], ("connect", "example.com", "93.184.216.34", 443))
        self.assertIn(("HEAD", "/"), calls)
        self.assertFalse(any(call[0] == "GET" for call in calls if len(call) == 2))
        self.assertEqual(result["findings"], [])

    def test_missing_headers_are_reported_only_as_informational_observations(self):
        class Response:
            status = 200

            def getheaders(self):
                return []

        class Connection:
            def __init__(self, host, address, port, timeout):
                pass

            def request(self, method, path, headers):
                pass

            def getresponse(self):
                return Response()

            def close(self):
                pass

        with patch.object(main, "resolve_public_addresses", return_value=["93.184.216.34"]), patch.object(
            main, "PinnedHTTPSConnection", Connection
        ):
            result = main.perform_passive_scan("https://example.com/")
        self.assertGreater(len(result["findings"]), 0)
        self.assertEqual(
            {finding["severity"] for finding in result["findings"]},
            {"info"},
        )
        self.assertTrue(
            all(
                finding["category"] == "configuration_observation"
                for finding in result["findings"]
            )
        )

    def test_redirect_to_another_or_private_host_is_rejected(self):
        class Response:
            status = 302

            def getheaders(self):
                return [("Location", "http://127.0.0.1/admin")]

        class Connection:
            def __init__(self, host, address, port, timeout):
                pass

            def request(self, method, path, headers):
                pass

            def getresponse(self):
                return Response()

            def close(self):
                pass

        with patch.object(main, "resolve_public_addresses", return_value=["93.184.216.34"]), patch.object(
            main, "PinnedHTTPConnection", Connection
        ):
            with self.assertRaises(main.ScanCheckError):
                main.perform_passive_scan("http://example.com/")

    def test_scan_creation_requires_authorization_and_persists_queued_owner_record(self):
        client, headers = self.authenticated_client()
        try:
            missing_authorization = client.post(
                "/api/scans",
                json={
                    "target_url": "https://example.com/",
                    "scan_type": main.SCAN_TYPE,
                    "authorized": False,
                },
                headers=headers,
            )
            self.assertEqual(missing_authorization.status_code, 400)
            private_target = client.post(
                "/api/scans",
                json={
                    "target_url": "http://127.0.0.1/",
                    "scan_type": main.SCAN_TYPE,
                    "authorized": True,
                },
                headers=headers,
            )
            self.assertEqual(private_target.status_code, 422)

            with patch.object(
                main,
                "execute_scan",
                side_effect=lambda scan_id: main.SCAN_CAPACITY.release(),
            ):
                created = client.post(
                    "/api/scans",
                    json={
                        "target_url": "https://example.com/security",
                        "scan_type": main.SCAN_TYPE,
                        "authorized": True,
                    },
                    headers=headers,
                )
            self.assertEqual(created.status_code, 202)
            self.assertEqual(created.json()["status"], "queued")
            db = SessionLocal()
            try:
                persisted = db.get(Scan, created.json()["id"])
                owner = db.query(User).filter(User.email == "person@example.com").first()
                self.assertEqual(persisted.owner_id, owner.id)
                self.assertEqual(persisted.target_url, "https://example.com/security")
            finally:
                db.close()
        finally:
            client.close()

    def test_scan_worker_persists_observed_findings_and_dashboard_aggregates(self):
        client, _ = self.authenticated_client()
        db = SessionLocal()
        try:
            owner = db.query(User).filter(User.email == "person@example.com").first()
            scan = Scan(
                owner_id=owner.id,
                target_url="https://example.com/",
                scan_type=main.SCAN_TYPE,
                status="queued",
                provider=main.SCAN_PROVIDER,
                authorized_at=main.utcnow(),
            )
            db.add(scan)
            db.commit()
            scan_id = scan.id
        finally:
            db.close()

        result = {
            "final_url": "https://example.com/",
            "http_status": 200,
            "redirect_count": 0,
            "findings": [
                main.make_scan_finding(
                    "Content-Security-Policy was not observed",
                    "The final response did not include the content-security-policy header.",
                    "Review a policy tailored to the site.",
                )
            ],
        }
        self.assertTrue(main.SCAN_CAPACITY.acquire(blocking=False))
        try:
            with patch.object(main, "perform_passive_scan", return_value=result):
                main.execute_scan(scan_id)
            db = SessionLocal()
            try:
                saved = db.get(Scan, scan_id)
                self.assertEqual(saved.status, "completed")
                self.assertEqual(saved.http_status, 200)
                self.assertEqual(len(saved.findings), 1)
            finally:
                db.close()
            summary = client.get("/api/scans/summary").json()
            self.assertEqual(summary["total_scans"], 1)
            self.assertEqual(summary["severity_counts"]["info"], 1)
            self.assertEqual(sum(day["count"] for day in summary["findings_over_time"]), 1)
        finally:
            client.close()

    def test_scan_and_report_resources_are_owned_by_the_authenticated_user(self):
        owner_client, owner_headers = self.authenticated_client()
        db = SessionLocal()
        other = User(
            name="Other User",
            email="other@example.com",
            password_hash=User.hash_password("correct horse battery"),
            email_verified=True,
        )
        db.add(other)
        db.commit()
        db.refresh(other)
        owner = db.query(User).filter(User.email == "person@example.com").first()
        scan = Scan(
            owner_id=owner.id,
            target_url="https://example.com/",
            scan_type=main.SCAN_TYPE,
            status="completed",
            provider=main.SCAN_PROVIDER,
            authorized_at=main.utcnow(),
        )
        db.add(scan)
        db.flush()
        finding = ScanFinding(
            scan_id=scan.id,
            severity="info",
            category="configuration_observation",
            title="Test observation",
            evidence="The header was not observed.",
            recommendation="Review the response header.",
            source=main.SCAN_PROVIDER,
        )
        db.add(finding)
        db.commit()
        scan_id, finding_id = scan.id, finding.id
        db.close()
        other_client, other_headers = self.authenticated_client("other@example.com")
        try:
            self.assertEqual(owner_client.get(f"/api/scans/{scan_id}").status_code, 200)
            self.assertEqual(other_client.get(f"/api/scans/{scan_id}").status_code, 404)
            self.assertEqual(other_client.get(f"/api/findings/{finding_id}").status_code, 404)
            self.assertEqual(other_client.get("/api/scans").json()["total"], 0)
            self.assertEqual(other_client.get("/api/scans/summary").json()["total_scans"], 0)
            self.assertEqual(other_client.get("/api/findings").json()["total"], 0)
            self.assertEqual(
                other_client.get(f"/api/scans/{scan_id}/report?format=json").status_code,
                404,
            )
            self.assertEqual(
                other_client.delete(
                    f"/api/scans/{scan_id}", headers=other_headers
                ).status_code,
                404,
            )
            json_report = owner_client.get(f"/api/scans/{scan_id}/report?format=json")
            pdf_report = owner_client.get(f"/api/scans/{scan_id}/report?format=pdf")
            self.assertEqual(json_report.status_code, 200)
            self.assertEqual(pdf_report.status_code, 200)
            self.assertTrue(pdf_report.content.startswith(b"%PDF"))
            self.assertEqual(
                owner_client.delete(
                    f"/api/scans/{scan_id}", headers=owner_headers
                ).status_code,
                204,
            )
            self.assertEqual(
                owner_client.get(f"/api/findings/{finding_id}").status_code,
                404,
            )
        finally:
            owner_client.close()
            other_client.close()


if __name__ == "__main__":
    unittest.main()
