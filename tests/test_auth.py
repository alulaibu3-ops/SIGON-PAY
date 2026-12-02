import asyncio
import base64
import hashlib
import os
import secrets
import tempfile
import unittest
from pathlib import Path

from fastapi.exceptions import RequestValidationError
from starlette.requests import Request

_test_database = tempfile.TemporaryDirectory()
_database_path = os.environ.get("DATABASE_PATH")
os.environ["DATABASE_PATH"] = str(Path(_test_database.name) / "test.db")
try:
    import app as sigon_app
finally:
    if _database_path is None:
        os.environ.pop("DATABASE_PATH", None)
    else:
        os.environ["DATABASE_PATH"] = _database_path


def make_password_hash(password: str, rounds: int = 100_000) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, rounds)

    def encode(value: bytes) -> str:
        return base64.urlsafe_b64encode(value).decode("ascii")

    return f"pbkdf2_sha256${rounds}${encode(salt)}${encode(digest)}"


def make_request(session: dict[str, str] | None = None) -> Request:
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/api/auth/login",
        "raw_path": b"/api/auth/login",
        "query_string": b"",
        "headers": [(b"x-csrf-token", b"test-csrf-token")],
        "client": ("127.0.0.1", 12345),
        "server": ("testserver", 80),
        "root_path": "",
        "app": sigon_app.app,
    }
    request = Request(scope)
    request.scope["session"] = dict(session or {})
    return request


class AdministratorAuthenticationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.settings = {
            "ADMIN_USERNAME": sigon_app.ADMIN_USERNAME,
            "ADMIN_PASSWORD_HASH": sigon_app.ADMIN_PASSWORD_HASH,
            "SESSION_SECRET": sigon_app.SESSION_SECRET,
            "COOKIE_SECURE_SETTING_VALID": sigon_app.COOKIE_SECURE_SETTING_VALID,
        }
        self.password = secrets.token_urlsafe(24)
        sigon_app.ADMIN_USERNAME = "test-admin"
        sigon_app.ADMIN_PASSWORD_HASH = make_password_hash(self.password)
        sigon_app.SESSION_SECRET = "test-session-secret-with-at-least-32-chars"
        sigon_app.COOKIE_SECURE_SETTING_VALID = True
        sigon_app.LOGIN_ATTEMPTS.clear()

    def tearDown(self) -> None:
        for name, value in self.settings.items():
            setattr(sigon_app, name, value)
        sigon_app.LOGIN_ATTEMPTS.clear()

    def submit_login(self, username: str, password: str) -> dict[str, str]:
        request = make_request({"csrf_token": "test-csrf-token"})
        sigon_app.require_csrf(request)
        return sigon_app.login(
            sigon_app.LoginRequest(username=username, password=password),
            request,
        )

    def test_correct_password_succeeds_and_preserves_password_whitespace(self) -> None:
        password_with_spaces = f" {self.password} "
        sigon_app.ADMIN_PASSWORD_HASH = make_password_hash(password_with_spaces)
        result = self.submit_login("test-admin", password_with_spaces)
        self.assertEqual(result["authenticated"], "true")
        self.assertEqual(result["username"], "test-admin")

    def test_documented_generator_hash_is_accepted(self) -> None:
        generated = make_password_hash(self.password, 600_000)
        rounds, salt, digest = sigon_app.parse_admin_password_hash(generated)
        self.assertEqual(rounds, 600_000)
        self.assertEqual(len(salt), 16)
        self.assertEqual(len(digest), hashlib.sha256().digest_size)
        self.assertTrue(generated.split("$")[2].endswith("=="))
        self.assertTrue(generated.split("$")[3].endswith("="))
        sigon_app.ADMIN_PASSWORD_HASH = generated
        self.assertTrue(sigon_app.verify_admin_password(self.password))

    def test_example_hash_placeholder_is_reported_as_unconfigured(self) -> None:
        sigon_app.ADMIN_PASSWORD_HASH = (
            "pbkdf2_sha256$600000$BASE64_SALT$BASE64_PASSWORD_HASH"
        )
        error = sigon_app.admin_auth_configuration_error()
        self.assertIsNotNone(error)
        self.assertIn(".env.example placeholder", error)

    def test_incorrect_password_fails_with_generic_error(self) -> None:
        with self.assertRaises(sigon_app.HTTPException) as raised:
            self.submit_login("test-admin", secrets.token_urlsafe(24))
        self.assertEqual(raised.exception.status_code, 401)
        self.assertEqual(raised.exception.detail, "Incorrect username or password.")

    def test_incorrect_username_fails_with_generic_error(self) -> None:
        with self.assertRaises(sigon_app.HTTPException) as raised:
            self.submit_login("not-the-admin", self.password)
        self.assertEqual(raised.exception.status_code, 401)
        self.assertEqual(raised.exception.detail, "Incorrect username or password.")

    def test_malformed_hash_is_rejected_without_exposing_it(self) -> None:
        malformed_hash = "pbkdf2_sha256$600000$not*base64$not*base64"
        sigon_app.ADMIN_PASSWORD_HASH = malformed_hash
        self.assertFalse(sigon_app.verify_admin_password("any password"))
        with self.assertRaises(sigon_app.HTTPException) as raised:
            self.submit_login("test-admin", self.password)
        self.assertEqual(raised.exception.status_code, 503)
        self.assertIn("ADMIN_PASSWORD_HASH", raised.exception.detail)
        self.assertNotIn(malformed_hash, raised.exception.detail)

    def test_missing_secret_key_disables_login(self) -> None:
        sigon_app.SESSION_SECRET = ""
        with self.assertRaises(sigon_app.HTTPException) as raised:
            self.submit_login("test-admin", self.password)
        self.assertEqual(raised.exception.status_code, 503)
        self.assertIn("SECRET_KEY", raised.exception.detail)

    def test_invalid_cookie_setting_disables_login_safely(self) -> None:
        sigon_app.COOKIE_SECURE_SETTING_VALID = False
        with self.assertRaises(sigon_app.HTTPException) as raised:
            self.submit_login("test-admin", self.password)
        self.assertEqual(raised.exception.status_code, 503)
        self.assertIn("COOKIE_SECURE", raised.exception.detail)

    def test_login_validation_response_does_not_echo_password(self) -> None:
        submitted_password = secrets.token_urlsafe(32)
        error = RequestValidationError(
            [
                {
                    "loc": ("body", "password"),
                    "msg": "String should have at most 256 characters",
                    "type": "string_too_long",
                    "input": submitted_password,
                }
            ]
        )
        response = asyncio.run(
            sigon_app.handle_request_validation_error(make_request(), error)
        )
        self.assertEqual(response.status_code, 422)
        self.assertNotIn(submitted_password.encode("ascii"), response.body)

    def test_dashboard_dependency_rejects_missing_session(self) -> None:
        dashboard_route = next(
            route
            for route in sigon_app.app.routes
            if getattr(route, "path", None) == "/api/dashboard"
        )
        admin_dependency = next(
            dependency.call
            for dependency in dashboard_route.dependant.dependencies
            if dependency.call is sigon_app.require_admin
        )
        with self.assertRaises(sigon_app.HTTPException) as raised:
            admin_dependency(make_request())
        self.assertEqual(raised.exception.status_code, 401)

    def test_signed_session_rejects_tampering(self) -> None:
        middleware = sigon_app.SignedSessionMiddleware(
            sigon_app.app, sigon_app.SESSION_SECRET
        )
        token = middleware.encode({"admin": "test-admin"})
        self.assertEqual(middleware.decode(token), {"admin": "test-admin"})
        self.assertEqual(middleware.decode(token[:-1] + "0"), {})

    def test_logout_clears_the_authenticated_session(self) -> None:
        request = make_request({"admin": "test-admin", "csrf_token": "test-csrf-token"})
        sigon_app.require_csrf(request)
        result = sigon_app.logout(request, "test-admin")
        self.assertEqual(result["authenticated"], "false")
        self.assertEqual(request.session, {})


def tearDownModule() -> None:
    _test_database.cleanup()


if __name__ == "__main__":
    unittest.main()
