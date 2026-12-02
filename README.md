# SIGON PAY

Private administrator dashboard for sending Safaricom M-PESA STK Push payment requests to one configured SIGON TECH SERVICES Till. It is not a multi-merchant or customer self-service payment platform.

The app starts in **sandbox** mode. Production payments require Safaricom Go Live approval, production Daraja credentials, a correctly configured Till/shortcode, and a publicly reachable HTTPS callback URL. An accepted STK request is only pending; a payment is recorded as successful only after a valid Safaricom callback reports `ResultCode: 0` and its amount, phone number, and receipt match the request.

## Requirements

- Python 3.10 or later
- Safaricom Daraja credentials for the selected environment
- A publicly reachable HTTPS address for callbacks (use a secure tunnel for local sandbox testing)

## Setup on Windows

Open PowerShell in this project folder:

```powershell
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
```

Edit `.env` and add your Safaricom sandbox consumer key, consumer secret, passkey, business shortcode, Till number, and public HTTPS callback URL. For a live Till, `DARAJA_BUSINESS_SHORTCODE` is the Safaricom-assigned organization HO/store shortcode for the STK integration, while `DARAJA_TILL_NUMBER` is the Buy Goods Till receiving funds (`PartyB`). Confirm the exact shortcode/Till pairing and Buy Goods STK capability with Safaricom before going live. The request uses `CustomerBuyGoodsOnline`.

The administrator password is accepted only as a salted PBKDF2-SHA256 hash in `ADMIN_PASSWORD_HASH`. Generate one with Python:

```powershell
.\venv\Scripts\python.exe -c "import base64,hashlib,secrets; p=input('Admin password: '); s=secrets.token_bytes(16); d=hashlib.pbkdf2_hmac('sha256',p.encode(),s,600000); e=lambda b:base64.urlsafe_b64encode(b).decode(); print('pbkdf2_sha256$600000$'+e(s)+'$'+e(d))"
```

The output format is `pbkdf2_sha256$600000$<salt>$<digest>`: the salt decodes to 16 bytes and the SHA-256 digest to 32 bytes. Keep any trailing `=` padding when copying the output. The literal `BASE64_SALT` and `BASE64_PASSWORD_HASH` values in `.env.example` are placeholders, not usable hashes.

Copy the printed value to `ADMIN_PASSWORD_HASH` and set `ADMIN_USERNAME`. Leave `ADMIN_PASSWORD` blank; it is present only as a compatibility/configuration placeholder and is not used for authentication. Set `SECRET_KEY` to a separate, random value of at least 32 characters. For production, set `COOKIE_SECURE=true` and terminate HTTPS at your trusted proxy. `COOKIE_SECURE=false` is for local HTTP development only.

The app validates these authentication settings at login and reports missing or malformed setting names without returning their values. Run the authentication tests with:

```powershell
.\venv\Scripts\python.exe -m unittest discover -s tests
```

`DARAJA_CALLBACK_URL` must be a public HTTPS URL ending in `/api/mpesa/callback`. Safaricom cannot deliver callbacks to `localhost`. The callback endpoint is public for Daraja delivery; all dashboard, history, status, and payment-initiation APIs require administrator authentication.

## Run

```powershell
.\venv\Scripts\python.exe -m uvicorn app:app --host 127.0.0.1 --port 8000
```

Visit <http://127.0.0.1:8000>. The SQLite database is created as `sigon_pay.db` on first run. Keep `.env` and the database out of source control and restrict access to backups.

## API

| Method | Path | Access | Purpose |
| --- | --- | --- | --- |
| GET | `/api/health` | Public | Health check |
| GET | `/api/auth/csrf` | Public | Obtain the same-site request token |
| GET | `/api/auth/me` | Admin | Verify current session |
| POST | `/api/auth/login` | CSRF token | Administrator login |
| POST | `/api/auth/logout` | Admin + CSRF | End administrator session |
| POST | `/api/stk-push` | Admin + CSRF | Initiate a customer STK Push |
| POST | `/api/mpesa/callback` | Public | Receive Safaricom payment result |
| GET | `/api/transactions/{id}/status` | Admin | Check the locally recorded transaction state |
| GET | `/api/dashboard` | Admin | Collection totals and transaction counts |
| GET | `/api/transactions?limit=50` | Admin | Recent transaction history (1–100 rows) |

Send `X-CSRF-Token` on authenticated state-changing requests. Transaction status is callback-authoritative; a successful HTTP response from the initial STK request is never treated as proof of payment.

## Operational notes

- The amount is an integer KSh value from 1 to 150,000. Kenyan numbers are normalized to `2547XXXXXXXX` or `2541XXXXXXXX`.
- The Till is fixed in server configuration. It is never supplied by a browser or returned by the API.
- Safaricom callbacks are processed idempotently; later duplicate callbacks cannot overwrite a final transaction state.
- If an STK request times out after submission, its state remains pending because Safaricom may still complete it. Check the transaction status before retrying to avoid duplicate payment requests.
- Use a single Uvicorn worker with the in-memory login rate limiter, or put a shared rate limiter in front of the app when deploying multiple workers.
- Sandbox testing does not verify live credentials, Till routing, or production readiness. Obtain Safaricom Go Live approval before switching `DARAJA_ENV=live`.
