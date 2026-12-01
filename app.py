import base64
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import sqlite3
import string
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import requests
from dotenv import load_dotenv
from fastapi import Body, Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field
from starlette.middleware.base import BaseHTTPMiddleware

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO").upper())
logger = logging.getLogger("sigon_pay")

DATABASE_PATH = Path(os.getenv("DATABASE_PATH", str(BASE_DIR / "sigon_pay.db")))
DARAJA_ENV = os.getenv("DARAJA_ENV", "sandbox").strip().lower()
SESSION_SECRET = os.getenv("SECRET_KEY", "")
ADMIN_USERNAME = os.getenv("ADMIN_USERNAME", "")
ADMIN_PASSWORD_HASH = os.getenv("ADMIN_PASSWORD_HASH", "")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "")
SESSION_HTTPS_ONLY = os.getenv("COOKIE_SECURE", "false").strip().lower() in {
    "1", "true", "yes", "on"
}
CALLBACK_URL = os.getenv("DARAJA_CALLBACK_URL", "").strip()
MAX_AMOUNT = 150_000
CSRF_HEADER = "X-CSRF-Token"
PHONE_PATTERN = re.compile(r"^254(?:7|1)\d{8}$")
LOGIN_ATTEMPTS: dict[str, list[float]] = {}
LOGIN_LOCK = threading.Lock()

if not SESSION_SECRET:
    logger.warning("SECRET_KEY is not configured; login will remain unavailable.")

app = FastAPI(title="SIGON PAY", docs_url=None, redoc_url=None)


class SignedSessionMiddleware(BaseHTTPMiddleware):
    def __init__(self, application: Any, secret_key: str, max_age: int = 12 * 60 * 60) -> None:
        super().__init__(application)
        self.secret_key = secret_key.encode("utf-8")
        self.max_age = max_age

    def decode(self, value: str | None) -> dict[str, Any]:
        if not value:
            return {}
        try:
            issued_text, payload_text, signature = value.split(".", 2)
            signed_value = f"{issued_text}.{payload_text}"
            expected = hmac.new(self.secret_key, signed_value.encode("ascii"), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected, signature):
                return {}
            issued_at = int(issued_text)
            if issued_at > time.time() or time.time() - issued_at > self.max_age:
                return {}
            payload = base64.urlsafe_b64decode(
                payload_text + "=" * (-len(payload_text) % 4)
            )
            session = json.loads(payload)
            return session if isinstance(session, dict) else {}
        except (ValueError, TypeError, UnicodeError):
            return {}

    def encode(self, session: dict[str, Any]) -> str:
        issued_text = str(int(time.time()))
        payload = json.dumps(session, separators=(",", ":"), sort_keys=True).encode("utf-8")
        payload_text = base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")
        signed_value = f"{issued_text}.{payload_text}"
        signature = hmac.new(
            self.secret_key, signed_value.encode("ascii"), hashlib.sha256
        ).hexdigest()
        return f"{signed_value}.{signature}"

    async def dispatch(self, request: Request, call_next: Any) -> Response:
        session = self.decode(request.cookies.get("sigon_session"))
        original_session = dict(session)
        request.scope["session"] = session
        response = await call_next(request)
        if session != original_session:
            if session:
                response.set_cookie(
                    "sigon_session",
                    self.encode(session),
                    max_age=self.max_age,
                    httponly=True,
                    secure=SESSION_HTTPS_ONLY,
                    samesite="strict",
                    path="/",
                )
            else:
                response.delete_cookie(
                    "sigon_session",
                    httponly=True,
                    secure=SESSION_HTTPS_ONLY,
                    samesite="strict",
                    path="/",
                )
        return response


app.add_middleware(
    SignedSessionMiddleware,
    secret_key=SESSION_SECRET or secrets.token_urlsafe(32),
)
app.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")


class LoginRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    username: str = Field(min_length=1, max_length=100)
    password: str = Field(min_length=1, max_length=256)


class StkPushRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    phone: str = Field(min_length=9, max_length=20)
    amount: int = Field(ge=1, le=MAX_AMOUNT)
    description: str = Field(default="", max_length=100)


def connect_db() -> sqlite3.Connection:
    DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DATABASE_PATH, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def initialize_database() -> None:
    with connect_db() as connection:
        connection.execute("PRAGMA journal_mode = WAL")
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS transactions (
                id TEXT PRIMARY KEY,
                reference TEXT NOT NULL UNIQUE,
                phone TEXT NOT NULL,
                amount INTEGER NOT NULL CHECK (amount >= 1),
                description TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL CHECK (status IN ('pending', 'successful', 'failed')),
                merchant_request_id TEXT,
                checkout_request_id TEXT UNIQUE,
                mpesa_receipt TEXT,
                transaction_date TEXT,
                result_code INTEGER,
                result_description TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_transactions_created "
            "ON transactions(created_at DESC)"
        )


initialize_database()


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def normalize_phone(value: str) -> str:
    compact = re.sub(r"[\s()+-]", "", value)
    if compact.startswith("0") and len(compact) == 10:
        compact = "254" + compact[1:]
    elif compact.startswith("7") or compact.startswith("1"):
        compact = "254" + compact
    if not PHONE_PATTERN.fullmatch(compact):
        raise HTTPException(
            status_code=422,
            detail="Enter a valid Kenyan mobile number, such as 0712345678 or 254712345678.",
        )
    return compact


def ensure_csrf(request: Request) -> str:
    token = request.session.get("csrf_token")
    if not isinstance(token, str):
        token = secrets.token_urlsafe(32)
        request.session["csrf_token"] = token
    return token


def require_csrf(request: Request) -> None:
    expected = request.session.get("csrf_token")
    provided = request.headers.get(CSRF_HEADER, "")
    if not isinstance(expected, str) or not hmac.compare_digest(expected, provided):
        raise HTTPException(status_code=403, detail="Request verification failed. Refresh and try again.")


def require_admin(request: Request) -> str:
    username = request.session.get("admin")
    if not isinstance(username, str):
        raise HTTPException(status_code=401, detail="Administrator login required.")
    return username


def decode_hash_part(value: str) -> bytes:
    return base64.urlsafe_b64decode(value.encode("ascii"))


def verify_admin_password(candidate: str) -> bool:
    if not ADMIN_PASSWORD_HASH:
        return False
    try:
        algorithm, rounds_text, salt_text, expected_text = ADMIN_PASSWORD_HASH.split("$", 3)
        rounds = int(rounds_text)
        if algorithm != "pbkdf2_sha256" or not 100_000 <= rounds <= 2_000_000:
            return False
        salt = decode_hash_part(salt_text)
        expected = decode_hash_part(expected_text)
        actual = hashlib.pbkdf2_hmac("sha256", candidate.encode("utf-8"), salt, rounds)
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError, UnicodeError):
        return False


def login_is_limited(client_ip: str) -> bool:
    now = time.monotonic()
    with LOGIN_LOCK:
        attempts = [at for at in LOGIN_ATTEMPTS.get(client_ip, []) if now - at < 900]
        LOGIN_ATTEMPTS[client_ip] = attempts
        return len(attempts) >= 5


def record_login_failure(client_ip: str) -> None:
    with LOGIN_LOCK:
        LOGIN_ATTEMPTS.setdefault(client_ip, []).append(time.monotonic())


def check_origin(request: Request) -> None:
    origin = request.headers.get("origin")
    if origin:
        parsed_origin = urlparse(origin)
        if parsed_origin.netloc != request.url.netloc or parsed_origin.scheme != request.url.scheme:
            raise HTTPException(status_code=403, detail="Cross-origin requests are not allowed.")


def daraja_base_url() -> str:
    if DARAJA_ENV == "sandbox":
        return "https://sandbox.safaricom.co.ke"
    if DARAJA_ENV == "live":
        return "https://api.safaricom.co.ke"
    raise HTTPException(status_code=503, detail="DARAJA_ENV must be sandbox or live.")


def required_daraja_config() -> tuple[str, str, str, str, str, str]:
    values = (
        os.getenv("DARAJA_CONSUMER_KEY", "").strip(),
        os.getenv("DARAJA_CONSUMER_SECRET", "").strip(),
        os.getenv("DARAJA_PASSKEY", "").strip(),
        os.getenv("DARAJA_BUSINESS_SHORTCODE", "").strip(),
        os.getenv("DARAJA_TILL_NUMBER", "").strip(),
        CALLBACK_URL,
    )
    if any(not value or value.startswith("replace_") for value in values):
        raise HTTPException(
            status_code=503,
            detail="M-PESA integration is not configured. Complete the Daraja settings in .env.",
        )
    parsed = urlparse(CALLBACK_URL)
    if parsed.scheme != "https" or not parsed.netloc:
        raise HTTPException(
            status_code=503,
            detail="DARAJA_CALLBACK_URL must be a publicly reachable HTTPS URL.",
        )
    return values


def get_access_token(base_url: str, consumer_key: str, consumer_secret: str) -> str:
    try:
        response = requests.get(
            f"{base_url}/oauth/v1/generate?grant_type=client_credentials",
            auth=(consumer_key, consumer_secret),
            timeout=(5, 15),
        )
        response.raise_for_status()
        body = response.json()
        if not isinstance(body, dict):
            raise ValueError("Invalid OAuth response")
        token = body.get("access_token")
        if not isinstance(token, str) or not token:
            raise ValueError("Access token missing")
        return token
    except (requests.RequestException, ValueError, requests.JSONDecodeError) as exc:
        logger.warning("Daraja OAuth request failed (%s).", type(exc).__name__)
        raise HTTPException(
            status_code=502,
            detail="Could not connect to Safaricom Daraja. Check credentials and try again.",
        ) from exc


def make_password(shortcode: str, passkey: str, timestamp: str) -> str:
    raw = f"{shortcode}{passkey}{timestamp}".encode("utf-8")
    return base64.b64encode(raw).decode("ascii")


def make_reference() -> str:
    alphabet = string.ascii_uppercase + string.digits
    return "SG" + "".join(secrets.choice(alphabet) for _ in range(10))


def transaction_dict(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "reference": row["reference"],
        "phone": row["phone"],
        "amount": row["amount"],
        "description": row["description"],
        "status": row["status"],
        "receipt": row["mpesa_receipt"],
        "transaction_date": row["transaction_date"],
        "result_description": row["result_description"],
        "created_at": row["created_at"],
    }


@app.middleware("http")
async def security_headers(request: Request, call_next: Any) -> Response:
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/")
def home() -> FileResponse:
    return FileResponse(BASE_DIR / "static" / "index.html")


@app.get("/api/health")
def health() -> dict[str, str]:
    environment = DARAJA_ENV if DARAJA_ENV in {"sandbox", "live"} else "unconfigured"
    return {"status": "ok", "service": "SIGON PAY", "environment": environment}


@app.get("/api/auth/csrf")
def csrf_token(request: Request) -> dict[str, str]:
    return {"csrf_token": ensure_csrf(request)}


@app.get("/api/auth/me")
def current_admin(admin: str = Depends(require_admin)) -> dict[str, str]:
    return {"authenticated": "true", "username": admin}


@app.post("/api/auth/login", dependencies=[Depends(require_csrf)])
def login(
    payload: LoginRequest,
    request: Request,
) -> dict[str, str]:
    check_origin(request)
    if not ADMIN_PASSWORD_HASH or len(SESSION_SECRET) < 32:
        raise HTTPException(
            status_code=503,
            detail="Administrator credentials are not configured. Set ADMIN_PASSWORD_HASH and a 32-character SECRET_KEY.",
        )
    client_ip = request.client.host if request.client else "unknown"
    if login_is_limited(client_ip):
        raise HTTPException(status_code=429, detail="Too many login attempts. Try again in 15 minutes.")
    valid_username = bool(ADMIN_USERNAME) and hmac.compare_digest(payload.username, ADMIN_USERNAME)
    if not (valid_username and verify_admin_password(payload.password)):
        record_login_failure(client_ip)
        raise HTTPException(status_code=401, detail="Incorrect username or password.")
    request.session.clear()
    request.session["admin"] = ADMIN_USERNAME
    ensure_csrf(request)
    with LOGIN_LOCK:
        LOGIN_ATTEMPTS.pop(client_ip, None)
    return {"authenticated": "true", "username": ADMIN_USERNAME}


@app.post("/api/auth/logout", dependencies=[Depends(require_csrf)])
def logout(
    request: Request,
    _: str = Depends(require_admin),
) -> dict[str, str]:
    check_origin(request)
    request.session.clear()
    return {"authenticated": "false"}


@app.post("/api/stk-push", status_code=202, dependencies=[Depends(require_csrf)])
def initiate_stk_push(
    payload: StkPushRequest,
    request: Request,
    _: str = Depends(require_admin),
) -> dict[str, Any]:
    check_origin(request)
    phone = normalize_phone(payload.phone)
    config = required_daraja_config()
    consumer_key, consumer_secret, passkey, shortcode, till_number, callback_url = config
    base_url = daraja_base_url()
    transaction_id = str(uuid.uuid4())
    reference = make_reference()
    created_at = utc_now()

    with connect_db() as connection:
        connection.execute(
            """
            INSERT INTO transactions
                (id, reference, phone, amount, description, status, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, 'pending', ?, ?)
            """,
            (
                transaction_id,
                reference,
                phone,
                payload.amount,
                payload.description,
                created_at,
                created_at,
            ),
        )

    try:
        access_token = get_access_token(base_url, consumer_key, consumer_secret)
    except HTTPException as exc:
        with connect_db() as connection:
            connection.execute(
                "UPDATE transactions SET status='failed', result_description=?, updated_at=? WHERE id=?",
                ("Safaricom authentication failed.", utc_now(), transaction_id),
            )
        raise exc

    timestamp = datetime.now().strftime("%Y%m%d%H%M%S")
    password = make_password(shortcode, passkey, timestamp)
    body = {
        "BusinessShortCode": shortcode,
        "Password": password,
        "Timestamp": timestamp,
        "TransactionType": "CustomerBuyGoodsOnline",
        "Amount": payload.amount,
        "PartyA": phone,
        "PartyB": till_number,
        "PhoneNumber": phone,
        "CallBackURL": callback_url,
        "AccountReference": reference,
        "TransactionDesc": payload.description.strip()[:20] or "SIGON PAY",
    }
    try:
        response = requests.post(
            f"{base_url}/mpesa/stkpush/v1/processrequest",
            json=body,
            headers={"Authorization": f"Bearer {access_token}"},
            timeout=(5, 30),
        )
        response.raise_for_status()
        result = response.json()
    except (requests.RequestException, ValueError, requests.JSONDecodeError) as exc:
        logger.warning("Daraja STK request outcome is unknown (%s).", type(exc).__name__)
        with connect_db() as connection:
            connection.execute(
                "UPDATE transactions SET result_description=?, updated_at=? WHERE id=?",
                ("Safaricom response not received; awaiting callback or status check.", utc_now(), transaction_id),
            )
        return {
            "transaction_id": transaction_id,
            "status": "pending",
            "message": "Safaricom did not confirm the request. Check its status before trying again.",
        }

    if str(result.get("ResponseCode", "")) != "0":
        message = str(result.get("ResponseDescription") or "Safaricom did not accept the STK request.")[:250]
        with connect_db() as connection:
            connection.execute(
                """
                UPDATE transactions
                SET status='failed', result_code=?, result_description=?, updated_at=?
                WHERE id=?
                """,
                (result.get("ResponseCode"), message, utc_now(), transaction_id),
            )
        raise HTTPException(status_code=502, detail=message)

    checkout_id = result.get("CheckoutRequestID")
    merchant_id = result.get("MerchantRequestID")
    if not isinstance(checkout_id, str) or not checkout_id:
        with connect_db() as connection:
            connection.execute(
                "UPDATE transactions SET result_description=?, updated_at=? WHERE id=?",
                ("Request accepted without a checkout reference; awaiting callback.", utc_now(), transaction_id),
            )
        return {
            "transaction_id": transaction_id,
            "status": "pending",
            "message": "Safaricom accepted the request. Final payment status is pending.",
        }

    with connect_db() as connection:
        connection.execute(
            """
            UPDATE transactions
            SET merchant_request_id=?, checkout_request_id=?, updated_at=?
            WHERE id=?
            """,
            (merchant_id, checkout_id, utc_now(), transaction_id),
        )
    return {
        "transaction_id": transaction_id,
        "status": "pending",
        "message": "STK Push sent. The customer must approve it on their phone.",
    }


@app.post("/api/mpesa/callback")
def mpesa_callback(payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
    body = payload.get("Body")
    if not isinstance(body, dict):
        raise HTTPException(status_code=400, detail="Invalid M-PESA callback.")
    callback = body.get("stkCallback")
    if not isinstance(callback, dict):
        raise HTTPException(status_code=400, detail="Invalid M-PESA callback.")
    checkout_id = callback.get("CheckoutRequestID")
    if not isinstance(checkout_id, str) or not checkout_id:
        raise HTTPException(status_code=400, detail="Callback is missing a checkout request ID.")

    with connect_db() as connection:
        row = connection.execute(
            "SELECT * FROM transactions WHERE checkout_request_id=?",
            (checkout_id,),
        ).fetchone()
        if row is None:
            logger.warning("Received M-PESA callback for an unknown checkout request.")
            return {"ResultCode": 0, "ResultDesc": "Accepted"}
        if row["status"] != "pending":
            return {"ResultCode": 0, "ResultDesc": "Already processed"}

        try:
            result_code = int(callback.get("ResultCode"))
        except (ValueError, TypeError):
            raise HTTPException(status_code=400, detail="Callback result code is invalid.")

        callback_metadata = callback.get("CallbackMetadata")
        metadata_items = callback_metadata.get("Item", []) if isinstance(callback_metadata, dict) else []
        metadata: dict[str, Any] = {}
        if isinstance(metadata_items, list):
            for item in metadata_items:
                if isinstance(item, dict) and isinstance(item.get("Name"), str):
                    metadata[item["Name"]] = item.get("Value")

        receipt = metadata.get("MpesaReceiptNumber")
        callback_amount = metadata.get("Amount")
        callback_phone = metadata.get("PhoneNumber")
        transaction_date = metadata.get("TransactionDate")
        success_metadata_valid = (
            isinstance(receipt, str)
            and bool(receipt.strip())
            and callback_amount is not None
            and str(callback_amount) == str(row["amount"])
            and callback_phone is not None
            and str(callback_phone) == row["phone"]
        )
        successful = result_code == 0 and success_metadata_valid
        status = "successful" if successful else "failed"
        result_description = (
            "Payment confirmed by Safaricom."
            if successful
            else (
                "Safaricom callback details did not match the requested payment."
                if result_code == 0
                else str(callback.get("ResultDesc") or "Payment was not completed.")[:250]
            )
        )
        connection.execute(
            """
            UPDATE transactions
            SET status=?, mpesa_receipt=?, transaction_date=?, result_code=?,
                result_description=?, updated_at=?
            WHERE id=? AND status='pending'
            """,
            (
                status,
                receipt if successful else None,
                str(transaction_date) if transaction_date is not None else None,
                result_code,
                result_description,
                utc_now(),
                row["id"],
            ),
        )
    return {"ResultCode": 0, "ResultDesc": "Accepted"}


@app.get("/api/transactions/{transaction_id}/status")
def transaction_status(
    transaction_id: str,
    _: str = Depends(require_admin),
) -> dict[str, Any]:
    with connect_db() as connection:
        row = connection.execute(
            """
            SELECT id, reference, status, amount, phone, mpesa_receipt,
                   description, transaction_date, result_description, created_at
            FROM transactions WHERE id=?
            """,
            (transaction_id,),
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Transaction not found.")
    return transaction_dict(row)


@app.get("/api/dashboard")
def dashboard(_: str = Depends(require_admin)) -> dict[str, int]:
    with connect_db() as connection:
        row = connection.execute(
            """
            SELECT
                COALESCE(SUM(CASE WHEN status='successful' THEN amount ELSE 0 END), 0)
                    AS total_collections,
                SUM(CASE WHEN status='successful' THEN 1 ELSE 0 END) AS successful_count,
                SUM(CASE WHEN status='pending' THEN 1 ELSE 0 END) AS pending_count,
                SUM(CASE WHEN status='failed' THEN 1 ELSE 0 END) AS failed_count
            FROM transactions
            """
        ).fetchone()
    return {
        "total_collections": row["total_collections"],
        "successful_count": row["successful_count"] or 0,
        "pending_count": row["pending_count"] or 0,
        "failed_count": row["failed_count"] or 0,
    }


@app.get("/api/transactions")
def transaction_history(
    _: str = Depends(require_admin),
    limit: int = 50,
) -> dict[str, Any]:
    if not 1 <= limit <= 100:
        raise HTTPException(status_code=422, detail="Limit must be between 1 and 100.")
    with connect_db() as connection:
        rows = connection.execute(
            "SELECT * FROM transactions ORDER BY created_at DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return {"transactions": [transaction_dict(row) for row in rows]}

