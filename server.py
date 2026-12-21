#!/usr/bin/env python3
"""
Text to Voice - server version.
Browser (Chrome/Edge/Firefox/Safari) -> this server -> voice service -> MP3 back.
Because the voice request now leaves from the SERVER, not the browser,
Chrome users also get the real natural male/female Bangla/Hindi voices.

Two voice modes (auto-selected):
  1) AZURE mode (official, sellable): set AZURE_SPEECH_KEY + AZURE_SPEECH_REGION.
     Same voice names, official Microsoft Azure AI Speech API.
     Free F0 tier: 0.5 million neural characters/month.
  2) TEST mode (default, no key): edge-tts library -> Edge Read Aloud endpoint.
     Unofficial, no SLA, commercial rights NOT clearly granted.
     Use for testing/personal use only. Do NOT sell "unlimited" on this mode.
"""
import asyncio
import base64
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import time
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs

from aiohttp import ClientSession, ClientTimeout, web

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("ai-voice")

PORT = int(os.environ.get("PORT", "8000"))
AZURE_KEY = os.environ.get("AZURE_SPEECH_KEY", "").strip()
AZURE_REGION = os.environ.get("AZURE_SPEECH_REGION", "").strip()
RAZORPAY_WEBHOOK_SECRET = os.environ.get("RAZORPAY_WEBHOOK_SECRET", "").strip()
# --- PayPal (Website Payments Standard; only the seller email is needed) ---
# Paid plans, charged in USD by PayPal on BOTH plans:
#   starter-50000 : $10 = 50,000 characters
#   unlimited-20  : $20 = Unlimited
# PayPal India cannot receive INR or domestic payments (since 1 Apr 2021),
# so PayPal is for buyers outside India; Indian buyers use the UPI scanner.
PAYPAL_EMAIL = os.environ.get("PAYPAL_EMAIL", "mdsalium82@gmail.com").strip()
PAYPAL_PLANS = {
    "starter-50000": {
        "plan": "starter", "name": "AI Voice 50,000 Characters Plan",
        "amountUsd": os.environ.get("PAYPAL_STARTER_USD", "10.00").strip(),
        "chars": 50000,
    },
    "unlimited-20": {
        "plan": "unlimited", "name": "AI Voice Unlimited Plan",
        "amountUsd": os.environ.get("PAYPAL_UNLIMITED_USD", "20.00").strip(),
        "chars": None,  # unlimited
    },
}
# IPN postback endpoint; set to https://ipnpb.sandbox.paypal.com/cgi-bin/webscr for sandbox tests.
PAYPAL_IPN_VERIFY_URL = os.environ.get(
    "PAYPAL_IPN_VERIFY_URL", "https://ipnpb.paypal.com/cgi-bin/webscr").strip()
paypal_payments = []      # verified IPN records (in-memory; move to DB to auto-activate)
paypal_seen_txn = set()   # txn_id de-duplication (PayPal retries IPN)
# --- Accounts: Sign Up form (name/email/password) -> email OTP verify ->
# --- account created with that password -> email/password login ---
# Real accounts live in Supabase Postgres (accessed only from this server
# with the service-role key), so the same account works on any device.
# OTP email is sent through Brevo's HTTPS API because Render free blocks
# SMTP ports. Secrets below are server-only and are never sent to the page.
#   SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY  (database; service role = secret)
#   BREVO_API_KEY, OTP_FROM_EMAIL            (OTP email; API key = secret)
#   AUTH_SECRET                              (signs session/setup tokens)
#   OWNER_EMAILS                             (comma list; owner user list)
#   GOOGLE_CLIENT_ID                         (public; Continue with Google)
SUPABASE_URL = os.environ.get("SUPABASE_URL", "").strip().rstrip("/")
SUPABASE_SERVICE_ROLE_KEY = os.environ.get("SUPABASE_SERVICE_ROLE_KEY", "").strip()
BREVO_API_KEY = os.environ.get("BREVO_API_KEY", "").strip()
RESEND_API_KEY = os.environ.get("RESEND_API_KEY", "").strip()
OTP_FROM_EMAIL = os.environ.get("OTP_FROM_EMAIL", "").strip()
OTP_FROM_NAME = os.environ.get("OTP_FROM_NAME", "AI Voice").strip() or "AI Voice"
OTP_SECRET = os.environ.get("OTP_SECRET", "").strip()
OTP_TTL_SECONDS = int(os.environ.get("OTP_TTL_SECONDS", "300"))
OTP_RESEND_COOLDOWN = int(os.environ.get("OTP_RESEND_COOLDOWN", "30"))
OTP_MAX_ATTEMPTS = 5
otp_send_log = defaultdict(list)  # email/ip/purpose -> [timestamps] rate limit
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
GOOGLE_CLIENT_ID = os.environ.get("GOOGLE_CLIENT_ID", "").strip()
AUTH_SECRET = os.environ.get("AUTH_SECRET", "").strip()
OWNER_EMAILS = {
    e.strip().lower()
    for e in os.environ.get("OWNER_EMAILS", "").split(",") if e.strip()
}
_EPHEMERAL_SESSION_SECRET = secrets.token_hex(32)


class DuplicateAccount(Exception):
    pass


class DatabaseError(Exception):
    pass


def _db_configured() -> bool:
    return bool(SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY)


def _otp_configured() -> bool:
    return bool(OTP_FROM_EMAIL and (BREVO_API_KEY or RESEND_API_KEY))


def _email_auth_configured() -> bool:
    return _db_configured() and _otp_configured()


def _google_configured() -> bool:
    return bool(GOOGLE_CLIENT_ID)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_time(value):
    if isinstance(value, (int, float)):
        return float(value)
    if not value:
        return 0.0
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return 0.0


def _supabase_headers() -> dict:
    """Headers for Supabase PostgREST.

    New sb_secret_/sb_publishable_ keys are opaque, not JWTs: Supabase
    requires them on the apikey header only. Sending one as
    Authorization: Bearer can be rejected as an invalid JWT.
    Legacy service_role/anon keys are JWTs and keep the old shape:
    apikey + Authorization: Bearer.
    """
    headers = {
        "apikey": SUPABASE_SERVICE_ROLE_KEY,
        "Content-Type": "application/json",
        "Accept": "application/json",
        "Prefer": "return=representation",
    }
    if not SUPABASE_SERVICE_ROLE_KEY.startswith("sb_"):
        headers["Authorization"] = f"Bearer {SUPABASE_SERVICE_ROLE_KEY}"
    return headers


def _safe_error_code(text: str) -> str:
    """PostgREST/Postgres error code only; never log the message/body."""
    try:
        data = json.loads(text)
    except Exception:  # noqa: BLE001
        return ""
    if isinstance(data, dict):
        code = str(data.get("code") or "")
        if re.fullmatch(r"[A-Za-z0-9_.-]{1,40}", code):
            return code
    return ""


async def _db_request(method: str, table: str, params=None, payload=None):
    """One Supabase PostgREST call. Secret key stays on the server."""
    if not _db_configured():
        raise DatabaseError("Database is not configured")
    url = f"{SUPABASE_URL}/rest/v1/{table}"
    try:
        async with ClientSession(timeout=ClientTimeout(total=15)) as session:
            async with session.request(
                method, url, params=params or {}, json=payload,
                headers=_supabase_headers()
            ) as r:
                text = await r.text()
                if r.status not in (200, 201, 204):
                    code = _safe_error_code(text)
                    # Safe diagnostics only: no key, email, body or message.
                    log.warning(
                        "Supabase request failed method=%s table=%s "
                        "status=%s code=%s key_type=%s",
                        method, table, r.status, code or "-",
                        "sb_secret" if SUPABASE_SERVICE_ROLE_KEY.startswith(
                            "sb_secret_") else "legacy_or_other")
                    if r.status == 409 and code == "23505":
                        raise DuplicateAccount("duplicate")
                    raise DatabaseError(
                        f"Supabase HTTP {r.status} code {code or '-'}")
                if not text:
                    return []
                data = json.loads(text)
                return data if isinstance(data, list) else [data]
    except (DuplicateAccount, DatabaseError):
        raise
    except Exception as e:  # noqa: BLE001 - never leak DB details to browser
        log.warning("Supabase request error method=%s table=%s type=%s",
                    method, table, type(e).__name__)
        raise DatabaseError("Supabase request failed") from e


async def _db_get_user(email: str):
    rows = await _db_request(
        "GET", "app_users",
        params={"select": "*", "email": f"eq.{email}", "limit": "1"})
    return rows[0] if rows else None


async def _db_get_user_by_google_sub(sub: str):
    rows = await _db_request(
        "GET", "app_users",
        params={"select": "*", "google_sub": f"eq.{sub}", "limit": "1"})
    return rows[0] if rows else None


async def _db_create_user(payload: dict):
    rows = await _db_request("POST", "app_users", payload=payload)
    return rows[0] if rows else payload


async def _db_update_user(email: str, payload: dict):
    payload = dict(payload, updated_at=_now_iso())
    rows = await _db_request(
        "PATCH", "app_users",
        params={"email": f"eq.{email}"}, payload=payload)
    return rows[0] if rows else None


async def _db_save_otp(email: str, purpose: str, code_hash: str) -> dict:
    # A new code cancels every older unconsumed code for this purpose.
    await _db_request(
        "PATCH", "auth_otps",
        params={"email": f"eq.{email}", "purpose": f"eq.{purpose}",
                "consumed_at": "is.null"},
        payload={"consumed_at": _now_iso()})
    now = time.time()
    rows = await _db_request("POST", "auth_otps", payload={
        "email": email,
        "purpose": purpose,
        "code_hash": code_hash,
        "expires_at": datetime.fromtimestamp(
            now + OTP_TTL_SECONDS, timezone.utc).isoformat(),
        "attempts": 0,
        "last_sent_at": datetime.fromtimestamp(now, timezone.utc).isoformat(),
    })
    return rows[0] if rows else {}


async def _db_get_otp(email: str, purpose: str):
    rows = await _db_request(
        "GET", "auth_otps",
        params={"select": "*", "email": f"eq.{email}",
                "purpose": f"eq.{purpose}", "consumed_at": "is.null",
                "order": "created_at.desc", "limit": "1"})
    return rows[0] if rows else None


async def _db_update_otp(otp_id, payload: dict):
    if otp_id is None:
        return None
    rows = await _db_request(
        "PATCH", "auth_otps", params={"id": f"eq.{otp_id}"}, payload=payload)
    return rows[0] if rows else None


async def _db_list_users():
    return await _db_request(
        "GET", "app_users",
        params={
            "select": "email,name,provider,plan,plan_until,chars_limit,"
                      "chars_used_today,created_at,last_login_at",
            "order": "created_at.desc", "limit": "500"})


async def _db_insert_payment(payload: dict):
    try:
        rows = await _db_request("POST", "payments", payload=payload)
        return rows[0] if rows else payload
    except DuplicateAccount:
        return None  # same provider transaction already recorded


def _otp_secret() -> bytes:
    raw = OTP_SECRET or AUTH_SECRET or BREVO_API_KEY or RESEND_API_KEY \
        or _EPHEMERAL_SESSION_SECRET
    return hashlib.sha256(("otp:" + raw).encode()).digest()


def _otp_hash(email: str, purpose: str, code: str) -> str:
    return hmac.new(
        _otp_secret(), f"{purpose}:{email}:{code}".encode(),
        hashlib.sha256).hexdigest()


def _session_secret() -> bytes:
    raw = AUTH_SECRET or OTP_SECRET or _EPHEMERAL_SESSION_SECRET
    return hashlib.sha256(("session:" + raw).encode()).digest()


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _make_signed_token(payload: dict) -> str:
    body = _b64url(json.dumps(payload, separators=(",", ":")).encode())
    sig = hmac.new(_session_secret(), body.encode(), hashlib.sha256).hexdigest()
    return f"{body}.{sig}"


def _verify_signed_token(token: str):
    try:
        body, sig = str(token or "").rsplit(".", 1)
    except ValueError:
        return None
    expected = hmac.new(
        _session_secret(), body.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return None
    try:
        padded = body + "=" * (-len(body) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded.encode()))
    except Exception:  # noqa: BLE001
        return None
    if not isinstance(payload, dict) or float(payload.get("exp") or 0) < time.time():
        return None
    return payload


def _make_session_token(email: str) -> str:
    now = int(time.time())
    return _make_signed_token({
        "kind": "session", "email": email, "iat": now,
        "exp": now + 30 * 24 * 3600})


def _make_setup_token(email: str, purpose: str) -> str:
    now = int(time.time())
    return _make_signed_token({
        "kind": "password_setup", "email": email, "purpose": purpose,
        "iat": now, "exp": now + 10 * 60})


def _session_email(request: web.Request) -> str:
    auth = request.headers.get("Authorization", "")
    token = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
    payload = _verify_signed_token(token)
    if payload and payload.get("kind") == "session":
        email = str(payload.get("email") or "").strip().lower()
        return email if EMAIL_RE.match(email) else ""
    # Accept the pre-database token shape (email.exp.signature) so an
    # already signed-in Google user is not logged out by this update.
    parts = token.rsplit(".", 2)
    if len(parts) == 3:
        email, exp, sig = parts
        expected = hmac.new(
            _session_secret(), f"{email}.{exp}".encode(),
            hashlib.sha256).hexdigest()
        if hmac.compare_digest(sig, expected) and float(exp) >= time.time() \
                and EMAIL_RE.match(email):
            return email.lower()
    return ""


def _hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode(), salt=salt, n=16384, r=8, p=1, dklen=32)
    return "scrypt$16384$8$1${}${}".format(_b64url(salt), _b64url(digest))


def _verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt_b64, digest_b64 = str(stored or "").split("$")
        if scheme != "scrypt":
            return False
        salt = base64.urlsafe_b64decode(salt_b64 + "=" * (-len(salt_b64) % 4))
        expected = base64.urlsafe_b64decode(
            digest_b64 + "=" * (-len(digest_b64) % 4))
        digest = hashlib.scrypt(
            password.encode(), salt=salt, n=int(n), r=int(r), p=int(p),
            dklen=len(expected))
    except Exception:  # noqa: BLE001
        return False
    return hmac.compare_digest(digest, expected)


def _public_user(user: dict) -> dict:
    """Only safe account fields ever leave the server (never hashes).

    Owner accounts (OWNER_EMAILS) are always Unlimited for their own use:
    no character limit and no expiry, whatever the stored row says.
    Ordinary users keep their stored plan/limit unchanged.
    """
    email = str(user.get("email") or "").strip().lower()
    is_owner = email in OWNER_EMAILS
    return {
        "email": email,
        "name": str(user.get("name") or email.split("@")[0]).strip(),
        "picture": str(user.get("picture") or ""),
        "provider": str(user.get("provider") or "email"),
        "plan": "unlimited" if is_owner else str(user.get("plan") or "free"),
        "planUntil": None if is_owner else user.get("plan_until"),
        "charsLimit": None if is_owner else user.get("chars_limit"),
        "charsUsedToday": user.get("chars_used_today"),
        "isOwner": is_owner,
    }


def _auth_success(user: dict, status: int = 200) -> web.Response:
    public = _public_user(user)
    return web.json_response(
        {"ok": True, **public, "user": public,
         "token": _make_session_token(public["email"])}, status=status)


def _verify_google_id_token(credential: str) -> dict:
    """Verify a Google ID token with Google's official library.

    This checks the signature against Google's rotating public keys, the
    audience (must be OUR client ID), the issuer and the expiry. Never trust
    name/email decoded in the browser without this server-side check.
    """
    from google.auth.transport import requests as google_requests
    from google.oauth2 import id_token as google_id_token

    claims = google_id_token.verify_oauth2_token(
        credential, google_requests.Request(), GOOGLE_CLIENT_ID)
    if claims.get("iss") not in ("accounts.google.com", "https://accounts.google.com"):
        raise ValueError("Wrong token issuer")
    email = str(claims.get("email") or "").strip().lower()
    email_verified = claims.get("email_verified")
    if email_verified is not True and str(email_verified).lower() != "true":
        raise ValueError("Google email is not verified")
    if not EMAIL_RE.match(email) or not claims.get("sub"):
        raise ValueError("Google token has no verified email")
    return {
        "sub": str(claims["sub"]),
        "email": email,
        "name": str(claims.get("name") or email.split("@")[0]).strip(),
        "picture": str(claims.get("picture") or ""),
    }


async def _send_otp_email(email: str, code: str, purpose: str = "signup") -> None:
    action = "reset your AI Voice password" if purpose == "reset" \
        else "create your AI Voice account"
    subject = f"Your AI Voice verification code: {code}"
    text = (f"Your AI Voice verification code is {code}.\n\n"
            f"Use it to {action}. It expires in {OTP_TTL_SECONDS // 60} minutes. "
            "If you did not ask for this code, ignore this email.")
    html = (f"<p>Your AI Voice verification code is:</p>"
            f"<p style='font-size:32px;font-weight:bold;letter-spacing:6px'>{code}</p>"
            f"<p>Use it to {action}. It expires in {OTP_TTL_SECONDS // 60} minutes. "
            "If you did not ask for this code, ignore this email.</p>")
    async with ClientSession(timeout=ClientTimeout(total=15)) as session:
        if BREVO_API_KEY:
            async with session.post(
                "https://api.brevo.com/v3/smtp/email",
                headers={"api-key": BREVO_API_KEY, "Content-Type": "application/json",
                         "Accept": "application/json"},
                json={"sender": {"name": OTP_FROM_NAME, "email": OTP_FROM_EMAIL},
                      "to": [{"email": email}], "subject": subject,
                      "textContent": text, "htmlContent": html},
            ) as r:
                if r.status not in (200, 201):
                    body = await r.text()
                    log.warning("Brevo OTP email failed status=%s code=%s",
                                r.status, _safe_error_code(body) or "-")
                    raise RuntimeError(f"Brevo HTTP {r.status}")
            return
        async with session.post(
            "https://api.resend.com/emails",
            headers={"Authorization": f"Bearer {RESEND_API_KEY}",
                     "Content-Type": "application/json"},
            json={"from": f"{OTP_FROM_NAME} <{OTP_FROM_EMAIL}>", "to": [email],
                  "subject": subject, "text": text, "html": html},
        ) as r:
            if r.status not in (200, 201):
                raise RuntimeError(f"Resend HTTP {r.status}")


def _rate_limited(key: str, limit: int, window: int) -> bool:
    now = time.time()
    hits = [t for t in otp_send_log[key] if now - t < window]
    otp_send_log[key] = hits
    if len(hits) >= limit:
        return True
    hits.append(now)
    return False


def _request_ip(request: web.Request) -> str:
    return request.headers.get(
        "X-Forwarded-For", request.remote or "?").split(",")[0].strip()


async def _json_body(request: web.Request):
    try:
        data = await request.json()
    except Exception:  # noqa: BLE001
        return None
    return data if isinstance(data, dict) else None


def _auth_not_ready() -> web.Response:
    return web.json_response(
        {"error": "Email account sign-in is being set up. "
                  "Please use Continue with Google for now."},
        status=503)


async def handle_otp_send(request: web.Request) -> web.Response:
    """Send the email OTP code. The Sign Up form's name/password stay in
    the browser and are only sent after this code is verified.
    purpose=reset sends the same kind of code for a forgotten password."""
    data = await _json_body(request)
    if data is None:
        return web.json_response({"error": "JSON body required"}, status=400)
    email = str(data.get("email") or "").strip().lower()
    purpose = str(data.get("purpose") or "signup").strip().lower()
    if purpose not in ("signup", "reset"):
        return web.json_response({"error": "Unknown code purpose."}, status=400)
    if not EMAIL_RE.match(email):
        return web.json_response(
            {"error": "Please enter a valid email address."}, status=400)
    if not _email_auth_configured():
        return _auth_not_ready()
    ip = _request_ip(request)
    if _rate_limited(f"otp-email:{purpose}:{email}", 5, 3600) or \
            _rate_limited(f"otp-ip:{purpose}:{ip}", 20, 3600):
        return web.json_response(
            {"error": "Too many codes requested. Please try again after some time."},
            status=429)
    try:
        existing = await _db_get_user(email)
        if purpose == "signup" and existing:
            return web.json_response({
                "error": "This email already has an account. "
                         "Log in with your password, or use Forgot password.",
                "code": "account_exists"}, status=409)
        if purpose == "reset" and not existing:
            # Generic answer: do not reveal whether an email is registered.
            return web.json_response({
                "ok": True, "expiresIn": OTP_TTL_SECONDS,
                "resendAfter": OTP_RESEND_COOLDOWN})
        prev = await _db_get_otp(email, purpose)
        if prev:
            wait = OTP_RESEND_COOLDOWN - (time.time() - _parse_time(
                prev.get("last_sent_at")))
            if wait > 0:
                wait = int(wait) + 1
                return web.json_response({
                    "error": f"Please wait {wait} seconds before asking "
                             "for a new code.",
                    "retryAfter": wait}, status=429)
        code = f"{secrets.randbelow(900000) + 100000:06d}"
        saved = await _db_save_otp(
            email, purpose, _otp_hash(email, purpose, code))
        try:
            await _send_otp_email(email, code, purpose)
        except Exception:  # noqa: BLE001
            await _db_update_otp(saved.get("id"), {"consumed_at": _now_iso()})
            return web.json_response(
                {"error": "Could not send the code to your email. "
                          "Please check the email and try again."},
                status=502)
    except DatabaseError:
        return web.json_response(
            {"error": "Account service is busy. Please try again."}, status=502)
    # Code is only in the email - never in this response or on screen.
    return web.json_response({
        "ok": True, "expiresIn": OTP_TTL_SECONDS,
        "resendAfter": OTP_RESEND_COOLDOWN})


async def handle_otp_verify(request: web.Request) -> web.Response:
    data = await _json_body(request)
    if data is None:
        return web.json_response({"error": "JSON body required"}, status=400)
    email = str(data.get("email") or "").strip().lower()
    purpose = str(data.get("purpose") or "signup").strip().lower()
    code = re.sub(r"\D", "", str(data.get("code") or ""))
    if purpose not in ("signup", "reset") or not EMAIL_RE.match(email) \
            or len(code) != 6:
        return web.json_response(
            {"error": "Please enter all 6 digits of the code."}, status=400)
    if not _email_auth_configured():
        return _auth_not_ready()
    try:
        rec = await _db_get_otp(email, purpose)
        if not rec:
            return web.json_response(
                {"error": "This code is no longer valid. "
                          "Tap Resend code for a new one."}, status=400)
        if time.time() > _parse_time(rec.get("expires_at")):
            await _db_update_otp(rec.get("id"), {"consumed_at": _now_iso()})
            return web.json_response(
                {"error": "This code has expired. "
                          "Tap Resend code for a new one."}, status=400)
        if not hmac.compare_digest(
                str(rec.get("code_hash") or ""),
                _otp_hash(email, purpose, code)):
            attempts = int(rec.get("attempts") or 0) + 1
            left = OTP_MAX_ATTEMPTS - attempts
            payload = {"attempts": attempts}
            if left <= 0:
                payload["consumed_at"] = _now_iso()
            await _db_update_otp(rec.get("id"), payload)
            if left <= 0:
                return web.json_response(
                    {"error": "Too many wrong tries. "
                              "Tap Resend code for a new code.",
                     "triesLeft": 0}, status=400)
            return web.json_response(
                {"error": f"Wrong code \u2014 {left} "
                          f"{'try' if left == 1 else 'tries'} left.",
                 "triesLeft": left}, status=400)
        await _db_update_otp(rec.get("id"), {"consumed_at": _now_iso()})
    except DatabaseError:
        return web.json_response(
            {"error": "Account service is busy. Please try again."}, status=502)
    # Short-lived token only lets this verified email set a password next.
    return web.json_response({
        "ok": True, "email": email, "purpose": purpose,
        "setupToken": _make_setup_token(email, purpose)})


async def handle_password_set(request: web.Request) -> web.Response:
    """After OTP verify: signup creates the account with the name/password
    from the Sign Up form; reset replaces the password."""
    data = await _json_body(request)
    if data is None:
        return web.json_response({"error": "JSON body required"}, status=400)
    payload = _verify_signed_token(str(data.get("setupToken") or ""))
    if not payload or payload.get("kind") != "password_setup":
        return web.json_response(
            {"error": "This verification has expired. "
                      "Ask for a new email code."}, status=401)
    email = str(payload.get("email") or "").strip().lower()
    purpose = str(payload.get("purpose") or "")
    password = str(data.get("password") or "")
    name = str(data.get("name") or "").strip()[:80]
    if purpose not in ("signup", "reset") or not EMAIL_RE.match(email):
        return web.json_response(
            {"error": "This verification has expired. "
                      "Ask for a new email code."}, status=401)
    if len(password) < 8 or len(password) > 128:
        return web.json_response(
            {"error": "Password must be at least 8 characters."}, status=400)
    if not _db_configured():
        return _auth_not_ready()
    password_hash = await asyncio.to_thread(_hash_password, password)
    try:
        existing = await _db_get_user(email)
        if purpose == "signup":
            if existing:
                return web.json_response({
                    "error": "This email already has an account. "
                             "Log in with your password, or use Forgot password.",
                    "code": "account_exists"}, status=409)
            user = await _db_create_user({
                "email": email,
                "name": name or email.split("@")[0].replace(".", " "),
                "password_hash": password_hash,
                "provider": "email",
                "plan": "free",
                "last_login_at": _now_iso(),
            })
            return _auth_success(user, status=201)
        if not existing:
            return web.json_response(
                {"error": "No account was found for this email."}, status=404)
        provider = "email+google" if existing.get("google_sub") else "email"
        user = await _db_update_user(email, {
            "password_hash": password_hash,
            "provider": provider,
            "last_login_at": _now_iso(),
        }) or dict(existing, password_hash=password_hash, provider=provider)
        return _auth_success(user)
    except DuplicateAccount:
        return web.json_response({
            "error": "This email already has an account. "
                     "Log in with your password, or use Forgot password.",
            "code": "account_exists"}, status=409)
    except DatabaseError:
        return web.json_response(
            {"error": "Account service is busy. Please try again."}, status=502)


async def handle_login(request: web.Request) -> web.Response:
    data = await _json_body(request)
    if data is None:
        return web.json_response({"error": "JSON body required"}, status=400)
    email = str(data.get("email") or "").strip().lower()
    password = str(data.get("password") or "")
    if not EMAIL_RE.match(email) or not password:
        return web.json_response(
            {"error": "Enter your email and password."}, status=400)
    if not _db_configured():
        return _auth_not_ready()
    ip = _request_ip(request)
    if _rate_limited("login-email:" + email, 20, 3600) or \
            _rate_limited("login-ip:" + ip, 60, 3600):
        return web.json_response(
            {"error": "Too many login tries. Please try again after some time."},
            status=429)
    try:
        user = await _db_get_user(email)
    except DatabaseError:
        return web.json_response(
            {"error": "Account service is busy. Please try again."}, status=502)
    if not user or not user.get("password_hash"):
        # Same message for unknown email / Google-only account / wrong pass.
        return web.json_response(
            {"error": "Email or password is not correct. "
                      "Use Forgot password, or Continue with Google."},
            status=401)
    ok = await asyncio.to_thread(
        _verify_password, password, str(user.get("password_hash") or ""))
    if not ok:
        return web.json_response(
            {"error": "Email or password is not correct."}, status=401)
    try:
        user = await _db_update_user(
            email, {"last_login_at": _now_iso()}) or user
    except DatabaseError:
        pass  # login itself already verified; do not block on this stamp
    return _auth_success(user)


async def handle_auth_me(request: web.Request) -> web.Response:
    email = _session_email(request)
    if not email:
        return web.json_response({"error": "Please log in again."}, status=401)
    if _db_configured():
        try:
            user = await _db_get_user(email)
        except DatabaseError:
            return web.json_response(
                {"error": "Account service is busy. Please try again."},
                status=502)
        if not user:
            return web.json_response(
                {"error": "Please log in again."}, status=401)
        return _auth_success(user)
    # Google-only fallback before the database is connected.
    return _auth_success({"email": email, "provider": "google", "plan": "free"})


async def handle_owner_users(request: web.Request) -> web.Response:
    """Owner-only user/subscription list. No password or OTP hashes."""
    email = _session_email(request)
    if not email or email not in OWNER_EMAILS:
        return web.json_response(
            {"error": "Log in with the owner email to see users."}, status=403)
    if not _db_configured():
        return _auth_not_ready()
    try:
        rows = await _db_list_users()
    except DatabaseError:
        return web.json_response(
            {"error": "Account service is busy. Please try again."}, status=502)
    users = []
    for row in rows:
        public = _public_user(row)
        public.update({
            "charsUsedToday": row.get("chars_used_today"),
            "createdAt": row.get("created_at"),
            "lastLoginAt": row.get("last_login_at"),
        })
        users.append(public)
    # Real database counts only. Rows are capped at 500 by _db_list_users;
    # "capped" tells the UI not to present the total as exact beyond that.
    summary = {
        "totalUsers": len(users),
        "freeUsers": sum(1 for u in users if u["plan"] == "free"),
        "starterUsers": sum(1 for u in users if u["plan"] == "starter"),
        "unlimitedUsers": sum(1 for u in users if u["plan"] == "unlimited"),
        # Owner is Unlimited for own use, not a paid subscription.
        "paidUsers": sum(1 for u in users
                         if u["plan"] in ("starter", "unlimited")
                         and not u["isOwner"]),
        "capped": len(users) >= 500,
    }
    return web.json_response({
        "ok": True, "users": users, "recentUsers": users[:10],
        "count": len(users), "summary": summary})


async def handle_auth_config(request: web.Request) -> web.Response:
    """Public login config for the page (no secret values)."""
    return web.json_response({
        "googleConfigured": _google_configured(),
        "googleClientId": GOOGLE_CLIENT_ID,
        "otpEmailConfigured": _otp_configured(),
        "databaseConfigured": _db_configured(),
        "emailPasswordConfigured": _email_auth_configured(),
    })


async def handle_google_auth(request: web.Request) -> web.Response:
    data = await _json_body(request)
    if data is None:
        return web.json_response({"error": "JSON body required"}, status=400)
    if not _google_configured():
        return web.json_response(
            {"error": "Google sign-in is not set up yet. Please use email login."},
            status=503)
    credential = str(data.get("credential") or "").strip()
    if not credential or len(credential) > 8192:
        return web.json_response(
            {"error": "Google sign-in did not finish. Please try again."},
            status=400)
    if _rate_limited("google-ip:" + _request_ip(request), 30, 3600):
        return web.json_response(
            {"error": "Too many sign-in tries. Please try again after some time."},
            status=429)
    try:
        user = await asyncio.to_thread(_verify_google_id_token, credential)
    except Exception:  # noqa: BLE001 - do not leak token details
        return web.json_response(
            {"error": "Google sign-in could not be verified. Please try again."},
            status=401)
    account = {
        "email": user["email"], "name": user["name"],
        "picture": user["picture"], "provider": "google", "plan": "free",
    }
    if _db_configured():
        try:
            existing = await _db_get_user(user["email"]) or \
                await _db_get_user_by_google_sub(user["sub"])
            if existing:
                provider = "email+google" if existing.get("password_hash") \
                    else "google"
                account = await _db_update_user(existing["email"], {
                    "name": user["name"], "picture": user["picture"],
                    "google_sub": user["sub"], "provider": provider,
                    "last_login_at": _now_iso(),
                }) or dict(existing, **account, provider=provider)
            else:
                account = await _db_create_user({
                    "email": user["email"], "name": user["name"],
                    "picture": user["picture"], "google_sub": user["sub"],
                    "provider": "google", "plan": "free",
                    "last_login_at": _now_iso(),
                })
        except DuplicateAccount:
            # Race with another first login: read the row that won.
            try:
                account = await _db_get_user(user["email"]) or account
            except DatabaseError:
                pass
        except DatabaseError:
            return web.json_response(
                {"error": "Account service is busy. Please try again."},
                status=502)
    response = _auth_success(account)
    return response



GUEST_DAILY_CHARS = int(os.environ.get("GUEST_DAILY_CHARS", "20000"))
MAX_CHARS_PER_REQUEST = int(os.environ.get("MAX_CHARS_PER_REQUEST", "3000"))

# UI voice name -> official neural voice id (same in both modes)
VOICES = {
    "Neerja": "en-IN-NeerjaNeural",       # English female, India
    "Aria": "en-US-AriaNeural",           # English female, USA
    "Prabhat": "en-IN-PrabhatNeural",     # English male, India
    "Guy": "en-US-GuyNeural",             # English male, USA
    "Tanisha": "bn-IN-TanishaaNeural",    # Bangla female, India
    "Nabanita": "bn-BD-NabanitaNeural",   # Bangla female, Bangladesh
    "Bashkar": "bn-IN-BashkarNeural",     # Bangla male, India
    "Pradeep": "bn-BD-PradeepNeural",     # Bangla male, Bangladesh
    "Swara": "hi-IN-SwaraNeural",         # Hindi female
    "Anjali": "hi-IN-SwaraNeural",        # Hindi female, 2nd tone (pitch shift)
    "Madhur": "hi-IN-MadhurNeural",       # Hindi male
    "Arjun": "hi-IN-MadhurNeural",        # Hindi male, 2nd tone (pitch shift)
}
PITCH_SHIFT = {"Anjali": "+8Hz", "Arjun": "-8Hz"}

# Bangla pronunciation: habitual-past -ত, past -ল, future -ব are spoken with -ো
# (ভাবত -> ভাবতো). Exceptions are nouns that must not change.
EXCEPTIONS = {
    "মত", "জগত", "সকল", "আসল", "মানব", "সম্ভব", "ডাকাত", "শিয়াল",
    "সকাল", "রাত", "হাত", "ভাত", "ফল", "জল", "বল", "সব", "কল", "দল",
    "পথ", "রথ", "শত", "গত", "হত", "নব", "ভব", "করব", "ধরব",
}
# note: করব/ধরব handled below by verb rule before exception check for -ব verbs
VERB_B = re.compile(r"(কর|ধর|যা|খা|দে|নে|হ|বল|চল|পড়|শুন|দেখ|লিখ)ব$")


def fix_bangla(text: str) -> str:
    def fix_word(w: str) -> str:
        core = w.strip("।,.!?;:\"'()")
        if not core or not re.search(r"[\u0980-\u09FF]", core):
            return w
        if VERB_B.search(core):
            return w.replace(core, core + "ো")
        if core in EXCEPTIONS:
            return w
        if re.search(r"[তল]$", core) and len(core) >= 3:
            return w.replace(core, core + "ো")
        return w

    return " ".join(fix_word(w) for w in text.split(" "))


# simple per-IP daily guest quota (in-memory; resets on restart -
# for real users move this counter to the database, see schema.sql)
usage = defaultdict(int)
usage_day = time.strftime("%Y-%m-%d")


def check_quota(ip: str, chars: int) -> bool:
    global usage_day
    today = time.strftime("%Y-%m-%d")
    if today != usage_day:
        usage.clear()
        usage_day = today
    if usage[ip] + chars > GUEST_DAILY_CHARS:
        return False
    usage[ip] += chars
    return True


async def synth_azure(text: str, voice_id: str, rate: str, pitch: str) -> bytes:
    lang = "-".join(voice_id.split("-")[:2])
    ssml = (
        f"<speak version='1.0' xml:lang='{lang}'>"
        f"<voice name='{voice_id}'>"
        f"<prosody rate='{rate}' pitch='{pitch}'>{text}</prosody>"
        f"</voice></speak>"
    )
    url = f"https://{AZURE_REGION}.tts.speech.microsoft.com/cognitiveservices/v1"
    headers = {
        "Ocp-Apim-Subscription-Key": AZURE_KEY,
        "Content-Type": "application/ssml+xml",
        "X-Microsoft-OutputFormat": "audio-24khz-48kbitrate-mono-mp3",
        "User-Agent": "TextToVoiceServer",
    }
    async with ClientSession() as s:
        async with s.post(url, data=ssml.encode("utf-8"), headers=headers) as r:
            if r.status != 200:
                raise RuntimeError(f"Azure TTS HTTP {r.status}: {await r.text()}")
            return await r.read()


async def synth_edge_test(text: str, voice_id: str, rate: str, pitch: str) -> bytes:
    import edge_tts  # unofficial test-mode client

    proxy = os.environ.get("https_proxy") or os.environ.get("HTTPS_PROXY") or None
    comm = edge_tts.Communicate(text, voice_id, rate=rate, pitch=pitch, proxy=proxy)
    audio = bytearray()
    async for chunk in comm.stream():
        if chunk["type"] == "audio":
            audio.extend(chunk["data"])
    if not audio:
        raise RuntimeError("No audio received from voice service")
    return bytes(audio)


async def synthesize(text: str, voice_name: str, rate: str, pitch: str):
    """One synthesis through the configured voice service -> (audio, mode)."""
    voice_id = VOICES[voice_name]
    if AZURE_KEY and AZURE_REGION:
        return await synth_azure(text, voice_id, rate, pitch), "azure-official"
    return await synth_edge_test(text, voice_id, rate, pitch), "edge-test-unofficial"


# --- Voice-artist samples: fixed text per artist, generated ONCE and cached ---
# Clicking an artist used to re-synthesize the same sample every time, so the
# voice arrived 3-4 seconds after the tap. Now each of the 12 samples is made
# once (warmed up in the background at startup, English first because the home
# page opens in English), kept in memory, and served with long-lived HTTP
# cache headers so the browser/CDN also keep it. Only these canonical
# (language, voice) pairs exist on /api/sample - no arbitrary text - so the
# endpoint cannot be used as free custom TTS and needs no quota.
SAMPLE_RATE = "-4%"
SAMPLE_PITCH_HZ = {"Anjali": 16, "Arjun": -16}  # matches the page's pitchHz
SAMPLE_TEXTS = {
    ("en", "Neerja"): "Hello! I am Neerja. I will read your text just like this.",
    ("en", "Aria"): "Hello! I am Aria. I will read your text just like this.",
    ("en", "Prabhat"): "Hello! I am Prabhat. I will read your text just like this.",
    ("en", "Guy"): "Hello! I am Guy. I will read your text just like this.",
    ("bn", "Tanisha"): "আসসালামু আলাইকুম! আমি তনিশা। আপনার লেখা আমি এভাবেই পড়ে শোনাব।",
    ("bn", "Nabanita"): "আসসালামু আলাইকুম! আমি নবনীতা। আপনার লেখা আমি এভাবেই পড়ে শোনাব।",
    ("bn", "Bashkar"): "আসসালামু আলাইকুম! আমি ভাস্কর। আপনার লেখা আমি এভাবেই পড়ে শোনাব।",
    ("bn", "Pradeep"): "আসসালামু আলাইকুম! আমি প্রদীপ। আপনার লেখা আমি এভাবেই পড়ে শোনাব।",
    ("hi", "Swara"): "नमस्ते! मैं स्वरा हूँ। आपका लिखा मैं ऐसे ही पढ़कर सुनाऊँगी।",
    ("hi", "Anjali"): "नमस्ते! मैं अंजलि हूँ। आपका लिखा मैं ऐसे ही पढ़कर सुनाऊँगी।",
    ("hi", "Madhur"): "नमस्ते! मैं मधुर हूँ। आपका लिखा मैं ऐसे ही पढ़कर सुनाऊँगा।",
    ("hi", "Arjun"): "नमस्ते! मैं अर्जुन हूँ। आपका लिखा मैं ऐसे ही पढ़कर सुनाऊँगा।",
}
SAMPLE_ORDER = list(SAMPLE_TEXTS.keys())  # en, then bn, then hi
_sample_cache = {}    # key -> (audio_bytes, mode, etag)
_sample_inflight = {}  # key -> asyncio.Task, so concurrent taps share one synth


def _sample_key(lang: str, voice_name: str):
    text = SAMPLE_TEXTS[(lang, voice_name)]
    pitch = PITCH_SHIFT.get(voice_name, "+0Hz")
    hz = SAMPLE_PITCH_HZ.get(voice_name, 0)
    if hz:
        base = int(re.sub(r"[^\-0-9]", "", pitch) or 0)
        pitch = f"{base + hz:+d}Hz"
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]
    return (lang, voice_name, digest, SAMPLE_RATE, pitch)


async def _make_sample(lang: str, voice_name: str):
    key = _sample_key(lang, voice_name)
    text = fix_bangla(SAMPLE_TEXTS[(lang, voice_name)])
    audio, mode = await synthesize(text, voice_name, key[3], key[4])
    etag = '"' + hashlib.sha256(audio).hexdigest()[:32] + '"'
    _sample_cache[key] = (audio, mode, etag)
    return _sample_cache[key]


async def get_sample(lang: str, voice_name: str):
    """Cached sample audio; concurrent requests await one shared synthesis."""
    key = _sample_key(lang, voice_name)
    if key in _sample_cache:
        return _sample_cache[key], True
    task = _sample_inflight.get(key)
    if task is None:
        task = asyncio.ensure_future(_make_sample(lang, voice_name))
        _sample_inflight[key] = task

        def _done(_t, k=key):
            _sample_inflight.pop(k, None)

        task.add_done_callback(_done)
    return await task, False


async def _warm_samples():
    # Gentle background warm-up: 2 at a time, English first. Failures are
    # retried naturally on the first real tap; never block startup/health.
    sem = asyncio.Semaphore(2)

    async def one(lang, voice_name):
        async with sem:
            try:
                await get_sample(lang, voice_name)
            except Exception as e:  # noqa: BLE001
                log.warning("sample warm-up failed %s/%s: %s", lang, voice_name, e)

    await asyncio.gather(*(one(lang, v) for lang, v in SAMPLE_ORDER))
    log.info("voice samples cached: %d/%d", len(_sample_cache), len(SAMPLE_TEXTS))


async def _start_sample_warmup(app: web.Application):
    if os.environ.get("SAMPLE_WARMUP", "1") != "0":
        app["sample_warmup"] = asyncio.ensure_future(_warm_samples())


async def handle_sample(request: web.Request) -> web.Response:
    lang = (request.query.get("lang") or "").strip().lower()
    voice_name = (request.query.get("voice") or "").strip()
    if (lang, voice_name) not in SAMPLE_TEXTS:
        return web.json_response({"error": "Unknown sample"}, status=404)
    try:
        (audio, mode, etag), hit = await get_sample(lang, voice_name)
    except Exception as e:  # noqa: BLE001
        return web.json_response({"error": str(e)}, status=502)
    headers = {
        "X-Voice-Mode": mode,
        "X-Sample-Cache": "HIT" if hit else "MISS",
        # Versioned URL (?v=1) + ETag: browsers keep the sample for a week,
        # so repeat taps play instantly even after a server restart.
        "Cache-Control": "public, max-age=604800, immutable",
        "ETag": etag,
    }
    if request.headers.get("If-None-Match") == etag:
        return web.Response(status=304, headers=headers)
    return web.Response(body=audio, content_type="audio/mpeg", headers=headers)


async def handle_tts(request: web.Request) -> web.Response:
    try:
        data = await request.json()
    except Exception:
        return web.json_response({"error": "JSON body required"}, status=400)
    text = (data.get("text") or "").strip()
    voice_name = data.get("voice") or "Tanisha"
    if voice_name not in VOICES:
        # UI sends e.g. "bn-IN, BashkarNeural" / "en-US, AriaNeural"
        m = re.match(r"^([a-z]{2}-[A-Z]{2}),\s*([A-Za-z]+Neural)$", str(voice_name))
        by_id = {v: k for k, v in VOICES.items()}
        if m and f"{m.group(1)}-{m.group(2)}" in by_id:
            voice_name = by_id[f"{m.group(1)}-{m.group(2)}"]
        else:
            return web.json_response({"error": f"Unknown voice: {voice_name}"}, status=400)
    if not text:
        return web.json_response({"error": "Text is empty"}, status=400)
    if len(text) > MAX_CHARS_PER_REQUEST:
        return web.json_response(
            {"error": f"Max {MAX_CHARS_PER_REQUEST} characters per request; split long text into parts"},
            status=413,
        )
    ip = request.headers.get("X-Forwarded-For", request.remote or "?").split(",")[0].strip()
    # TODO (selling): if user is logged in, check their plan in DB instead of guest quota.
    if data.get("guest", True) and not check_quota(ip, len(text)):
        return web.json_response(
            {"error": "Free daily limit finished. Please log in / upgrade."}, status=429
        )
    rate = data.get("rate") or "-4%"
    pitch = data.get("pitch") or PITCH_SHIFT.get(voice_name, "+0Hz")
    try:
        hz = int(data.get("pitchHz") or 0)
    except (TypeError, ValueError):
        hz = 0
    if hz:
        base = int(re.sub(r"[^\-0-9]", "", pitch) or 0)
        pitch = f"{base + hz:+d}Hz"
    text = fix_bangla(text)
    try:
        audio, mode = await synthesize(text, voice_name, rate, pitch)
    except Exception as e:  # noqa: BLE001
        return web.json_response({"error": str(e)}, status=502)
    return web.Response(
        body=audio,
        content_type="audio/mpeg",
        headers={"X-Voice-Mode": mode, "Cache-Control": "no-store"},
    )


# --- Country detection for pricing display (India: ₹ + UPI, else $ + PayPal) ---
# Order: CDN/proxy country headers first (no lookup, no IP leaves the server),
# then a cached IP-geolocation lookup, then the page falls back to the
# browser's timezone/language. The user can always switch currency manually.
GEO_HEADERS = ("CF-IPCountry", "X-Vercel-IP-Country", "X-Country-Code",
               "X-AppEngine-Country", "CloudFront-Viewer-Country")
_geo_cache = {}  # ip -> (country_or_None, expiry_ts)


def _clean_country(value):
    code = (value or "").strip().upper()
    if re.fullmatch(r"[A-Z]{2}", code) and code not in ("XX", "T1", "A1", "A2"):
        return code
    return None


def _client_ip(request: web.Request) -> str:
    forwarded = request.headers.get("X-Forwarded-For", "")
    ip = forwarded.split(",")[0].strip() or (request.remote or "")
    return ip


def _is_public_ip(ip: str) -> bool:
    import ipaddress

    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


async def _lookup_country(ip: str):
    now = time.time()
    cached = _geo_cache.get(ip)
    if cached and cached[1] > now:
        return cached[0]
    country = None
    if os.environ.get("GEO_LOOKUP", "1") != "0" and _is_public_ip(ip):
        try:
            timeout = ClientTimeout(total=2)
            async with ClientSession(timeout=timeout) as s:
                async with s.get(f"https://ipwho.is/{ip}?fields=country_code") as r:
                    if r.status == 200:
                        data = await r.json(content_type=None)
                        country = _clean_country(data.get("country_code"))
        except Exception:  # noqa: BLE001 - page falls back to timezone/language
            country = None
    if len(_geo_cache) > 5000:
        _geo_cache.clear()
    _geo_cache[ip] = (country, now + 3600)
    return country


async def handle_geo(request: web.Request) -> web.Response:
    country, source = None, None
    for header in GEO_HEADERS:
        country = _clean_country(request.headers.get(header))
        if country:
            source = "header"
            break
    if not country:
        country = await _lookup_country(_client_ip(request))
        source = "ip" if country else None
    return web.json_response(
        {"country": country,
         "currency": "INR" if country == "IN" else "USD" if country else None,
         "source": source},
        headers={"Cache-Control": "private, max-age=3600"})


async def handle_health(request: web.Request) -> web.Response:
    return web.json_response(
        {
            "ok": True,
            "mode": "azure-official" if (AZURE_KEY and AZURE_REGION) else "edge-test-unofficial",
            "voices": list(VOICES.keys()),
            "samplesCached": len(_sample_cache),
            "otpEmailConfigured": _otp_configured(),
            "databaseConfigured": _db_configured(),
            "emailPasswordConfigured": _email_auth_configured(),
            "googleConfigured": _google_configured(),
            "paypal": {"email": PAYPAL_EMAIL, "currency": "USD",
                       "plans": PAYPAL_PLANS,
                       "paymentsRecorded": len(paypal_payments)},
        }
    )


async def handle_razorpay_webhook(request: web.Request) -> web.Response:
    """Payment confirmation from Razorpay. Verifies signature, then you
    activate the user's plan in the database (see schema.sql / README)."""
    body = await request.read()
    if not RAZORPAY_WEBHOOK_SECRET:
        return web.json_response({"error": "Webhook secret not configured"}, status=501)
    signature = request.headers.get("X-Razorpay-Signature", "")
    expected = hmac.new(
        RAZORPAY_WEBHOOK_SECRET.encode(), body, hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(signature, expected):
        return web.json_response({"error": "Bad signature"}, status=400)
    # TODO: parse event payment.captured / subscription.activated,
    # find user by notes.user_id, set plan='starter' (50,000 chars) or
    # 'unlimited' per amount paid, plan_until=+30 days in DB.
    return web.json_response({"ok": True})


async def handle_paypal_ipn(request: web.Request) -> web.Response:
    """PayPal IPN: PayPal posts here after a payment. We post the message
    back to PayPal to verify it really came from PayPal, then check the
    receiver, amount and status before recording the payment.
    NOTE: recording only - auto-activating the buyer's plan needs the
    database login (schema.sql); until then the seller sends the
    activation code after seeing the payment (custom = buyer email)."""
    body = await request.read()
    try:
        async with ClientSession(timeout=None) as session:
            async with session.post(
                PAYPAL_IPN_VERIFY_URL,
                data=b"cmd=_notify-validate&" + body,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            ) as r:
                verdict = (await r.text()).strip()
    except Exception as e:  # noqa: BLE001
        print("PayPal IPN verify failed:", e)
        return web.Response(status=500, text="verify failed")  # PayPal will retry
    if verdict != "VERIFIED":
        print("PayPal IPN rejected, verdict:", verdict)
        return web.Response(status=400, text="invalid")
    fields = {k: v[0] for k, v in parse_qs(body.decode("utf-8", "replace")).items()}
    receiver = (fields.get("receiver_email") or fields.get("business") or "").strip().lower()
    txn_id = fields.get("txn_id", "")
    # The paid plan is identified by item_number; amount must match that plan
    # ($10 starter-50000 / $20 unlimited-20), so a $10 payment can never
    # be recorded as Unlimited.
    paid_plan = PAYPAL_PLANS.get(fields.get("item_number", ""))
    ok = (
        receiver == PAYPAL_EMAIL.lower()
        and fields.get("payment_status") == "Completed"
        and fields.get("mc_currency") == "USD"
        and paid_plan is not None
        and fields.get("mc_gross") == paid_plan["amountUsd"]
    )
    if not ok:
        print("PayPal IPN verified but not matching plan:", {
            k: fields.get(k) for k in
            ("receiver_email", "payment_status", "mc_currency", "mc_gross",
             "item_number", "txn_id")})
        return web.Response(status=200, text="ignored")
    if txn_id and txn_id in paypal_seen_txn:
        return web.Response(status=200, text="duplicate")
    if txn_id:
        paypal_seen_txn.add(txn_id)
    record = {
        "txn_id": txn_id,
        "buyer_email": fields.get("payer_email", ""),
        "account_email": fields.get("custom", ""),  # login email from the page
        "amount_usd": fields.get("mc_gross", ""),
        "item": fields.get("item_name", ""),
        "item_number": fields.get("item_number", ""),
        "plan": paid_plan["plan"],
        "chars": paid_plan["chars"],  # 50000 for $10 plan, None = unlimited
        "time": int(time.time()),
    }
    paypal_payments.append(record)
    if _db_configured():
        try:
            account_email = str(record["account_email"] or "").strip().lower()
            buyer = await _db_get_user(account_email) if account_email else None
            await _db_insert_payment({
                "user_id": buyer.get("id") if buyer else None,
                "provider": "paypal",
                "provider_txn_id": txn_id or None,
                "buyer_email": record["buyer_email"],
                "account_email": account_email,
                "amount_usd": record["amount_usd"],
                "plan": record["plan"],
                "status": "completed",
            })
            if buyer:
                await _db_update_user(account_email, {
                    "plan": record["plan"],
                    "chars_limit": record["chars"],
                    "plan_until": (datetime.now(timezone.utc) +
                                   timedelta(days=30)).isoformat(),
                })
        except DatabaseError as e:
            print("PayPal DB activation failed:", e)
            return web.Response(status=500, text="db failed")  # PayPal retries
    print("PayPal payment verified:", record)
    return web.Response(status=200, text="ok")


SITE_URL = "https://text-to-voice-78om.onrender.com"


def _simple_page(title: str, body: str) -> web.Response:
    html = (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
        f"<title>{title} | AI Voice</title>"
        "<style>body{font-family:system-ui,sans-serif;max-width:760px;margin:0 auto;"
        "padding:28px 20px;line-height:1.65;color:#17122b}h1{font-size:30px}"
        "a{color:#5b21b6}</style></head><body>"
        f"<h1>{title}</h1>{body}"
        "<p><a href=\"/\">Back to AI Voice</a> · "
        "<a href=\"/privacy\">Privacy Policy</a> · "
        "<a href=\"/terms\">Terms of Use</a></p></body></html>"
    )
    return web.Response(text=html, content_type="text/html")


async def handle_privacy(request: web.Request) -> web.Response:
    return _simple_page("Privacy Policy", """
<p>AI Voice turns text you enter into spoken audio in English, Bangla and Hindi.</p>
<h2>What we receive</h2>
<ul>
<li><strong>Text you type:</strong> sent to our server and on to the voice
service that creates the audio, only so your voice can be generated.</li>
<li><strong>Google sign-in:</strong> if you use Continue with Google, Google
shares your name, email address and profile picture with us so we can sign
you in and show your account. We do not receive your Google password.</li>
<li><strong>Email sign-in:</strong> your email address is used to send a
verification code and to identify your account. Your account email, name,
plan and a secure scrambled form of your password (never the password
itself) are stored in our database so the same account works on another
device.</li>
<li><strong>Payments:</strong> PayPal and UPI apps handle your payment
details themselves. We do not receive your card number or UPI PIN. We may
see the payment amount, transaction ID and the email you paid from, so your
plan can be activated.</li>
</ul>
<h2>Saved voices</h2>
<p>My Voice / History is stored in your own browser on this device (the
newest 50 voices per login email). It is not uploaded to our server, it will
not appear on another device or browser, and clearing your browser data
deletes it. Download MP3s you want to keep.</p>
<h2>Browser storage</h2>
<p>Your browser stores a sign-in token so you stay logged in. Clearing site
data signs you out and removes saved History voices.</p>
<h2>Questions</h2>
<p>Contact the seller using the details on your payment receipt.</p>
""")


async def handle_terms(request: web.Request) -> web.Response:
    return _simple_page("Terms of Use", """
<p>By using AI Voice you agree to these terms.</p>
<h2>Plans</h2>
<ul>
<li>Free Plan: listen free; up to 1,500 characters after login.</li>
<li>50,000 Characters Plan: $10 by PayPal, or &#8377;800 by UPI scanner.</li>
<li>Unlimited Plan: $20 by PayPal, or &#8377;1,500 by UPI scanner.</li>
</ul>
<h2>Activation</h2>
<p>Paid plans are activated manually. After paying, send the payment
screenshot or PayPal transaction ID to the seller; you will receive an
activation code to enter in the dashboard. Keep your payment receipt until
your plan is active.</p>
<h2>Saved voices</h2>
<p>My Voice / History is kept only in your browser on this device (newest 50
voices per login email), not on our server. It does not move to another
device, and clearing browser data deletes it, so download MP3s you want to
keep.</p>
<h2>Your text</h2>
<p>You are responsible for the text you enter and for how you use the audio
you generate. Do not use the service for unlawful content or to impersonate
another person.</p>
<h2>Availability</h2>
<p>The service is provided as available; voices, limits and prices may change,
and the free hosting may take a short time to wake up on the first visit.</p>
""")


async def handle_robots(request: web.Request) -> web.Response:
    return web.Response(
        text=f"User-agent: *\nAllow: /\nSitemap: {SITE_URL}/sitemap.xml\n",
        content_type="text/plain")


async def handle_sitemap(request: web.Request) -> web.Response:
    urls = "".join(
        f"<url><loc>{SITE_URL}{path}</loc></url>"
        for path in ("/", "/privacy", "/terms"))
    return web.Response(
        text=('<?xml version="1.0" encoding="UTF-8"?>'
              '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
              f"{urls}</urlset>"),
        content_type="application/xml")


async def handle_index(request: web.Request) -> web.FileResponse:
    return web.FileResponse(os.path.join(os.path.dirname(__file__), "public", "index.html"))


def create_app() -> web.Application:
    app = web.Application()
    app.router.add_get("/", handle_index)
    app.router.add_get("/privacy", handle_privacy)
    app.router.add_get("/terms", handle_terms)
    app.router.add_get("/robots.txt", handle_robots)
    app.router.add_get("/sitemap.xml", handle_sitemap)
    app.router.add_get("/api/health", handle_health)
    app.router.add_post("/api/tts", handle_tts)
    app.router.add_get("/api/sample", handle_sample)
    app.router.add_get("/api/geo", handle_geo)
    app.on_startup.append(_start_sample_warmup)
    app.router.add_get("/api/auth/config", handle_auth_config)
    app.router.add_post("/api/auth/google", handle_google_auth)
    app.router.add_post("/api/auth/login", handle_login)
    app.router.add_get("/api/auth/me", handle_auth_me)
    app.router.add_post("/api/auth/otp/send", handle_otp_send)
    app.router.add_post("/api/auth/otp/verify", handle_otp_verify)
    app.router.add_post("/api/auth/password/set", handle_password_set)
    app.router.add_get("/api/owner/users", handle_owner_users)
    app.router.add_post("/api/payment/webhook", handle_razorpay_webhook)
    app.router.add_post("/api/payment/paypal/ipn", handle_paypal_ipn)
    return app


def main() -> None:
    web.run_app(create_app(), host="0.0.0.0", port=PORT)


if __name__ == "__main__":
    main()
