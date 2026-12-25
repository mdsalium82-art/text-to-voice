#!/usr/bin/env python3
"""
Text to Voice - server version.
Browser (Chrome/Edge/Firefox/Safari) -> this server -> voice service -> MP3 back.
Because the voice request now leaves from the SERVER, not the browser,
Chrome users also get the real natural male/female Bangla/Hindi voices.

Voice modes (auto-selected):
  1) SARVAM mode (official, sellable): set SARVAM_API_KEY. Sarvam Bulbul
     English/Bangla/Hindi voices, paid from Sarvam credits. The owner can
     switch it OFF in Owner Dashboard; OFF uses test voice and spends no
     Sarvam credit. The switch is saved in the app_settings table.
  2) AZURE mode (official, sellable): AZURE_SPEECH_KEY + AZURE_SPEECH_REGION.
  3) TEST mode (default, no official key / Sarvam switched off): edge-tts.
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
# Bump together with <meta name="app-build"> in public/index.html on every
# page change: a browser holding an old cached page sees the mismatch via
# /api/health and reloads itself once onto the new page.
BUILD_ID = "2026-12-25-razorpay1"
SARVAM_API_KEY = os.environ.get("SARVAM_API_KEY", "").strip()
SARVAM_MODEL = os.environ.get("SARVAM_MODEL", "bulbul:v3").strip() or "bulbul:v3"
AZURE_KEY = os.environ.get("AZURE_SPEECH_KEY", "").strip()
AZURE_REGION = os.environ.get("AZURE_SPEECH_REGION", "").strip()
RAZORPAY_WEBHOOK_SECRET = os.environ.get("RAZORPAY_WEBHOOK_SECRET", "").strip()
# --- Razorpay (INR checkout for India; auto-activates the plan) ---
# Key ID is public (sent to Checkout.js); key secret and webhook secret
# are server-only env values and are never sent to the page or logged.
RAZORPAY_KEY_ID = os.environ.get("RAZORPAY_KEY_ID", "").strip()
RAZORPAY_KEY_SECRET = os.environ.get("RAZORPAY_KEY_SECRET", "").strip()
RAZORPAY_API_BASE = os.environ.get(
    "RAZORPAY_API_BASE", "https://api.razorpay.com/v1").strip().rstrip("/")
RAZORPAY_SITE_ID = "ai-voice"
RAZORPAY_PLANS = {
    "starter": {
        "plan": "starter", "name": "AI Voice 50,000 Characters Plan",
        "amount_paise": 80000, "amount_inr": 800, "chars": 50000,
    },
    "unlimited": {
        "plan": "unlimited", "name": "AI Voice Unlimited Plan",
        "amount_paise": 150000, "amount_inr": 1500, "chars": None,
    },
}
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
# Account plan limits. Free is a rolling 24-hour allowance: about
# 30 minutes of voice per day. Starter remains 50,000 characters/month.
FREE_DAILY_CHARS = 20000
STARTER_MONTHLY_CHARS = 50000
FREE_USAGE_WINDOW = timedelta(hours=24)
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
    base = ("email,name,provider,plan,plan_until,chars_limit,"
            "chars_used_today,created_at,last_login_at")
    try:
        return await _db_request(
            "GET", "app_users",
            params={"select": base + ",disabled,disabled_at,plan_started_at,usage_date,free_chars_used,free_usage_window_started_at",
                    "order": "created_at.desc", "limit": "500"})
    except DatabaseError:
        # Migration not run yet: list still works, nobody shows disabled.
        return await _db_request(
            "GET", "app_users",
            params={"select": base,
                    "order": "created_at.desc", "limit": "500"})


# --- Owner voice-provider switch (Sarvam Official Voice On/Off) ---
# Saved in app_settings so it survives restarts/deploys. Default ON when a
# Sarvam key exists; the owner turns it OFF to stop spending credit, and
# generation then falls back to the test voice. Cached briefly so every
# synthesis does not need a database round-trip.
_sarvam_setting = {"enabled": None, "checked_at": 0.0, "generation": 0}


async def _sarvam_enabled() -> bool:
    if not SARVAM_API_KEY:
        return False
    now = time.time()
    if _sarvam_setting["enabled"] is not None and \
            now - _sarvam_setting["checked_at"] < 15:
        return bool(_sarvam_setting["enabled"])
    enabled = os.environ.get("SARVAM_ENABLED", "1") != "0"
    if _db_configured():
        try:
            rows = await _db_request(
                "GET", "app_settings",
                params={"select": "value", "key": "eq.sarvam_enabled",
                        "limit": "1"})
            if rows:
                enabled = str(rows[0].get("value")).lower() in (
                    "true", "1", "on", "yes")
        except DatabaseError:
            pass  # table not migrated yet: env/default decides
    _sarvam_setting.update(enabled=enabled, checked_at=now)
    return enabled


async def _set_sarvam_enabled(enabled: bool) -> None:
    if _db_configured():
        # Upsert: PostgREST merge-duplicates on the primary key.
        url = f"{SUPABASE_URL}/rest/v1/app_settings"
        headers = dict(_supabase_headers(),
                       Prefer="resolution=merge-duplicates,return=representation")
        try:
            async with ClientSession(timeout=ClientTimeout(total=15)) as session:
                async with session.post(
                        url, json={"key": "sarvam_enabled",
                                   "value": "true" if enabled else "false",
                                   "updated_at": _now_iso()},
                        headers=headers) as r:
                    if r.status not in (200, 201, 204):
                        raise DatabaseError(f"Supabase HTTP {r.status}")
        except DatabaseError:
            raise
        except Exception as e:  # noqa: BLE001
            raise DatabaseError("Supabase request failed") from e
    _sarvam_setting.update(enabled=enabled, checked_at=time.time())
    _sarvam_setting["generation"] += 1
    _sample_cache.clear()  # samples must match the newly selected voice


async def _voice_settings_public() -> dict:
    return {
        "sarvamConfigured": bool(SARVAM_API_KEY),
        "sarvamEnabled": await _sarvam_enabled(),
        "sarvamModel": SARVAM_MODEL if SARVAM_API_KEY else None,
        "azureConfigured": bool(AZURE_KEY and AZURE_REGION),
    }


async def handle_owner_voice_settings(request: web.Request) -> web.Response:
    """Owner-only Sarvam Official Voice On/Off switch."""
    email = _session_email(request)
    if not email or email not in OWNER_EMAILS:
        return web.json_response(
            {"error": "Log in with the owner email to manage voice settings."},
            status=403)
    if request.method == "POST":
        data = await _json_body(request)
        if data is None or not isinstance(data.get("sarvamEnabled"), bool):
            return web.json_response(
                {"error": "sarvamEnabled true/false required"}, status=400)
        try:
            await _set_sarvam_enabled(data["sarvamEnabled"])
        except DatabaseError:
            return web.json_response(
                {"error": "Could not save the voice setting. "
                          "Run the app_settings migration, then try again."},
                status=502)
    return web.json_response(
        {"ok": True, "voiceSettings": await _voice_settings_public()})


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



def _parse_db_datetime(value):
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _free_usage_state(user: dict, now=None):
    """Effective Free usage in the current rolling 24-hour window.

    New schema: free_chars_used + free_usage_window_started_at.
    Before that migration, fall back to chars_used_today + usage_date
    (UTC calendar day) so deploy-before-migration still enforces 20,000.
    Returns (used, window_started_at_or_None, reset_at_or_None, new_schema).
    """
    now = now or datetime.now(timezone.utc)
    if "free_chars_used" in user or "free_usage_window_started_at" in user:
        started = _parse_db_datetime(user.get("free_usage_window_started_at"))
        used = int(user.get("free_chars_used") or 0)
        if not started or started + FREE_USAGE_WINDOW <= now:
            return 0, None, None, True
        return max(0, used), started, started + FREE_USAGE_WINDOW, True
    usage_date = str(user.get("usage_date") or "")[:10]
    if usage_date != now.date().isoformat():
        return 0, None, None, False
    reset = datetime(now.year, now.month, now.day, tzinfo=timezone.utc) \
        + timedelta(days=1)
    return max(0, int(user.get("chars_used_today") or 0)), None, reset, False


def _plan_limit(plan: str):
    if plan == "free":
        return FREE_DAILY_CHARS
    if plan == "starter":
        return STARTER_MONTHLY_CHARS
    return None


async def _reserve_free_chars(account: dict, chars: int):
    """Reserve Free-plan characters before synthesis.

    Returns (allowed, used_after_or_before, reset_at, rollback_payload).
    Reserving first prevents parallel requests bypassing the daily cap;
    the caller rolls the reservation back if synthesis fails.
    """
    now = datetime.now(timezone.utc)
    used, started, reset_at, new_schema = _free_usage_state(account, now)
    if used + chars > FREE_DAILY_CHARS:
        return False, used, reset_at, None
    new_used = used + chars
    if new_schema:
        started = started or now
        reset_at = started + FREE_USAGE_WINDOW
        payload = {
            "free_chars_used": new_used,
            "free_usage_window_started_at": started.isoformat(),
            # Keep the legacy display counter in step for Owner Dashboard.
            "chars_used_today": new_used,
            "usage_date": now.date().isoformat(),
            "chars_limit": FREE_DAILY_CHARS,
        }
        rollback = dict(payload, free_chars_used=used,
                        chars_used_today=used)
        if used == 0:
            rollback["free_usage_window_started_at"] = None
    else:
        reset_at = datetime(now.year, now.month, now.day,
                             tzinfo=timezone.utc) + timedelta(days=1)
        payload = {
            "chars_used_today": new_used,
            "usage_date": now.date().isoformat(),
            "chars_limit": FREE_DAILY_CHARS,
        }
        rollback = dict(payload, chars_used_today=used)
    await _db_update_user(account["email"], payload)
    return True, new_used, reset_at, rollback


def _public_user(user: dict) -> dict:
    """Only safe account fields ever leave the server (never hashes).

    Owner accounts (OWNER_EMAILS) are always Unlimited for their own use:
    no character limit and no expiry, whatever the stored row says.
    Ordinary users keep their stored plan/limit unchanged.
    """
    email = str(user.get("email") or "").strip().lower()
    is_owner = email in OWNER_EMAILS
    plan = "unlimited" if is_owner else str(user.get("plan") or "free").lower()
    if plan not in ("free", "starter", "unlimited"):
        plan = "free"
    free_used, _started, reset_at, _new_schema = _free_usage_state(user)
    chars_used = free_used if plan == "free" else int(
        user.get("chars_used_today") or 0)
    return {
        "email": email,
        "name": str(user.get("name") or email.split("@")[0]).strip(),
        "picture": str(user.get("picture") or ""),
        "provider": str(user.get("provider") or "email"),
        "plan": plan,
        "planStartedAt": None if is_owner else user.get("plan_started_at"),
        "planUntil": None if is_owner else user.get("plan_until"),
        "charsLimit": None if is_owner else _plan_limit(plan),
        "charsUsedToday": chars_used,
        "charsUsed": chars_used,
        "usageResetAt": reset_at.isoformat()
        if plan == "free" and reset_at else None,
        "isOwner": is_owner,
        # Owner accounts can never be disabled.
        "disabled": bool(user.get("disabled")) and not is_owner,
    }


def _is_disabled(user) -> bool:
    if not user:
        return False
    email = str(user.get("email") or "").strip().lower()
    return bool(user.get("disabled")) and email not in OWNER_EMAILS


def _disabled_response() -> web.Response:
    return web.json_response(
        {"error": "Your account is disabled. Please contact support.",
         "code": "account_disabled"}, status=403)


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
        if _is_disabled(existing):
            return _disabled_response()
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
    if _is_disabled(user):
        return _disabled_response()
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
        if _is_disabled(user):
            return _disabled_response()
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
        "count": len(users), "summary": summary,
        "voiceSettings": await _voice_settings_public()})


async def handle_owner_update_user(request: web.Request) -> web.Response:
    """Owner controls: activate a plan (free/starter/unlimited) and
    disable/enable an account. Owner session required (OWNER_EMAILS);
    the page PIN gate stays as the first lock. An owner account can
    never be disabled."""
    email = _session_email(request)
    if not email or email not in OWNER_EMAILS:
        return web.json_response(
            {"error": "Log in with the owner email to manage users."},
            status=403)
    if not _db_configured():
        return _auth_not_ready()
    data = await _json_body(request)
    if data is None:
        return web.json_response({"error": "JSON body required"}, status=400)
    target = str(data.get("email") or "").strip().lower()
    if not EMAIL_RE.match(target):
        return web.json_response({"error": "User email is not valid."},
                                 status=400)
    action = str(data.get("action") or "").strip().lower()
    plan = str(data.get("plan") or "").strip().lower()
    if action not in ("plan", "disable", "enable", "save"):
        return web.json_response({"error": "Unknown action."}, status=400)
    if action in ("plan", "save") and plan not in ("free", "starter", "unlimited"):
        return web.json_response({"error": "Unknown plan."}, status=400)
    if (action == "disable" or (action == "save" and data.get("disabled"))) \
            and target in OWNER_EMAILS:
        return web.json_response(
            {"error": "An owner account cannot be disabled."}, status=400)
    try:
        existing = await _db_get_user(target)
        if not existing:
            return web.json_response(
                {"error": "No account was found for this email."}, status=404)
        if action == "plan":
            now = datetime.now(timezone.utc)
            payload = {
                "plan": plan,
                "chars_limit": _plan_limit(plan),
                # Start/end dates saved so Owner Dashboard can show when
                # the plan was taken, for how long, and when it ends.
                "plan_started_at": (
                    now.isoformat()
                    if plan in ("starter", "unlimited") else None),
                "plan_until": (
                    (now + timedelta(days=30)).isoformat()
                    if plan in ("starter", "unlimited") else None),
                "chars_used_today": 0,
            }
        elif action == "disable":
            payload = {"disabled": True, "disabled_at": _now_iso()}
        elif action == "enable":
            payload = {"disabled": False, "disabled_at": None}
        else:
            # User control panel Save: plan + account On/Off + dates, one go.
            def _parse_date(value):
                raw = str(value or "").strip()
                if not raw:
                    return None
                try:
                    dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
                except ValueError:
                    return "invalid"
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                return dt
            now = datetime.now(timezone.utc)
            disabled = bool(data.get("disabled"))
            if plan == "free":
                started = until = None
            else:
                started = _parse_date(data.get("planStartedAt")) or now
                until = _parse_date(data.get("planUntil")) \
                    or (started + timedelta(days=30)
                        if started != "invalid" else "invalid")
                if started == "invalid" or until == "invalid" or until <= started:
                    return web.json_response(
                        {"error": "Plan end date must be after the start date."},
                        status=400)
            payload = {
                "plan": plan,
                "chars_limit": _plan_limit(plan),
                "plan_started_at": started.isoformat() if started else None,
                "plan_until": until.isoformat() if until else None,
                "chars_used_today": 0,
                "disabled": disabled,
                "disabled_at": _now_iso() if disabled else None,
            }
        if action in ("plan", "save"):
            payload["usage_date"] = datetime.now(timezone.utc).date().isoformat()
            if "free_chars_used" in existing or \
                    "free_usage_window_started_at" in existing:
                payload["free_chars_used"] = 0
                payload["free_usage_window_started_at"] = None
        user = await _db_update_user(target, payload) \
            or dict(existing, **payload)
    except DatabaseError:
        return web.json_response(
            {"error": "Account service is busy. Please try again."},
            status=502)
    public = _public_user(user)
    public.update({
        "createdAt": user.get("created_at"),
        "lastLoginAt": user.get("last_login_at"),
    })
    return web.json_response({"ok": True, "user": public})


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
            if existing and _is_disabled(existing):
                return _disabled_response()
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
    "Sonia": "en-GB-SoniaNeural",         # English female, UK
    "Tanisha": "bn-IN-TanishaaNeural",    # Bangla female, India
    "Nabanita": "bn-BD-NabanitaNeural",   # Bangla female, Bangladesh
    "Bashkar": "bn-IN-BashkarNeural",     # Bangla male, India
    "Pradeep": "bn-BD-PradeepNeural",     # Bangla male, Bangladesh
    "Mou": "bn-IN-TanishaaNeural",        # Bangla female, warm tone (pitch shift)
    "Swara": "hi-IN-SwaraNeural",         # Hindi female
    "Anjali": "hi-IN-SwaraNeural",        # Hindi female, 2nd tone (pitch shift)
    "Madhur": "hi-IN-MadhurNeural",       # Hindi male
    "Arjun": "hi-IN-MadhurNeural",        # Hindi male, 2nd tone (pitch shift)
    "Kavita": "hi-IN-SwaraNeural",        # Hindi female, warm tone (pitch shift)
}
PITCH_SHIFT = {"Anjali": "+8Hz", "Arjun": "-8Hz", "Mou": "-8Hz", "Kavita": "-10Hz"}

# Bangla pronunciation: habitual-past -ত, past -ল, future -ব are spoken with -ো
# (ভাবত -> ভাবতো, বলল -> বললো, শোনাব -> শোনাবো). This mirrors the page's
# respelling exactly, including its noun exceptions, so text the page has
# already normalized is never "fixed" a second time into wrong words such
# as বিশালো / দেয়ালো / পাগলো (the old short exception list did that).
BN_FIX_EXACT = {
    "যেত": "যেতো",
    "খেত": "খেতো",
    "পেত": "পেতো",
    "দিত": "দিতো",
    "নিত": "নিতো",
    "গেল": "গেলো",
    "এল": "এলো",
    "পেল": "পেলো",
    "দিল": "দিলো",
    "নিল": "নিলো",
    "ছিল": "ছিলো",
    "হল": "হলো",
    "রইল": "রইলো",
    "সইল": "সইলো",
    "বইল": "বইলো",
    "হইল": "হইলো",
    "যাব": "যাবো",
    "খাব": "খাবো",
    "পাব": "পাবো",
    "দেব": "দেবো",
    "নেব": "নেবো",
    "বসাত": "বসাতো",
    "ওঠাত": "ওঠাতো",
    "মারাত": "মারাতো",
    "ধরাত": "ধরাতো",
    "খাটাত": "খাটাতো",
    "আনাত": "আনাতো",
    "করাত": "করাতো",
    "বসাল": "বসালো",
    "ওঠাল": "ওঠালো",
    "মারাল": "মারালো",
    "ধরাল": "ধরালো",
    "ডাকাল": "ডাকালো",
    "খাটাল": "খাটালো",
    "আনাল": "আনালো",
    "বসাব": "বসাবো",
    "ওঠাব": "ওঠাবো",
    "মারাব": "মারাবো",
    "ধরাব": "ধরাবো",
    "ডাকাব": "ডাকাবো",
    "খাটাব": "খাটাবো",
    "আনাব": "আনাবো",
    "করাব": "করাবো",
    "সবসময়": "সব সময়",
    "কিভাবে": "কীভাবে"
}
BN_FIX_EXCEPTIONS = set(
    "মত জগত শরত ভরত পর্বত অভিমত সহমত একমত দ্বিমত জনমত মতামত অসত আদত সুরত কুদরত শরিয়ত হকিকত হাকিকত লানত মেহনত সুন্নত উম্মত হিকমত নসিহত মুসিবত কিয়ামত কেয়ামত ইবাদত মহব্বত সোহবত খিদমত আমানত জামানত হেফাজত ইজাজত দৌলত নেয়ামত কেরামত হিম্মত কিসমত রহমত বরকত ফুরসত হযরত ইজ্জত হাজত শরাফত তরিকত খেলাফত ইমামত ডাকাত প্রভাত সংঘাত ব্যাঘাত প্রতিঘাত জামাত জান্নাত শাহাদাত মোনাজাত মুনাজাত নেহাত হায়াত নাজাত আখেরাত সালতানাত সকল আসল নকল পাগল ছাগল বাদল কাজল সবল দুর্বল কোমল শ্যামল উজ্জ্বল চঞ্চল অঞ্চল মঙ্গল জঙ্গল কমল বিমল নির্মল শীতল বোতল মাদল কোতল মণ্ডল কুণ্ডল অমল পরিমল সজল অতল কাতল আঁচল পিছল কুশল কৌশল ফসল বিকাল শিয়াল বেড়াল খেয়াল দেয়াল বিশাল মাতাল কাঙাল পাতাল রসাল বেতাল রাখাল আড়াল করাল ভয়াল দয়াল গোপাল নেপাল ভূপাল মানব দানব কেশব মাধব যাদব পাণ্ডব কৌরব রাঘব ভৈরব বৈষ্ণব উৎসব সম্ভব অসম্ভব বিপ্লব পল্লব আরব নীরব গৌরব বৈভব সব শব যব রব কিতাব হিসাব জবাব নবাব কাবাব শরাব স্বভাব প্রভাব খেতাব গোলাব নেকাব হিজাব জনাব আসহাব ইনকিলাব".split()
)


def _fix_bangla_word(w: str) -> str:
    if w in BN_FIX_EXACT:
        return BN_FIX_EXACT[w]
    if w in BN_FIX_EXCEPTIONS:
        return w
    if w.endswith("ছিল"):
        return w + "ো"  # করছিল -> করছিলো
    if len(w) < 2:
        return w
    last, prev = w[-1], w[-2]
    prev_consonant = bool(re.match(r"[ক-হড়ঢ়য়]", prev))
    if prev_consonant and last in ("ত", "ব"):
        return w + "ো"
    if prev_consonant and last == "ল" and len(w) >= 3:
        return w + "ো"
    if len(w) >= 5 and re.search(r"(াত|াল|াব)$", w):
        return w + "ো"
    if w.endswith("াইত"):
        return w + "ো"  # চাইত, গাইত
    return w


def fix_bangla(text: str) -> str:
    return re.sub(r"[\u0980-\u09FF]+", lambda m: _fix_bangla_word(m.group(0)), text)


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


# UI artist -> Sarvam Bulbul v3 speaker (all 15 distinct, gender-matched).
# Bulbul v3 speakers are shared across languages; language_code selects
# English (en-IN), Bangla (bn-IN) or Hindi (hi-IN) pronunciation.
SARVAM_SPEAKERS = {
    "Neerja": "ishita", "Aria": "shreya", "Prabhat": "ratan",
    "Guy": "aditya", "Sonia": "ritu",
    "Tanisha": "roopa", "Nabanita": "suhani", "Bashkar": "rehan",
    "Pradeep": "kabir", "Mou": "rupali",
    "Swara": "priya", "Anjali": "kavya", "Madhur": "shubh",
    "Arjun": "ashutosh", "Kavita": "kavitha",
}
VOICE_LANG = {
    **{v: "en-IN" for v in ("Neerja", "Aria", "Prabhat", "Guy", "Sonia")},
    **{v: "bn-IN" for v in ("Tanisha", "Nabanita", "Bashkar", "Pradeep", "Mou")},
    **{v: "hi-IN" for v in ("Swara", "Anjali", "Madhur", "Arjun", "Kavita")},
}


class SarvamError(RuntimeError):
    def __init__(self, status: int):
        self.status = status
        if status == 402:
            msg = ("Official voice credit has finished. "
                   "Please try again later.")
        elif status in (401, 403):
            msg = "Official voice is not available right now."
        elif status == 429:
            msg = "Official voice is busy. Please try again in a moment."
        else:
            msg = "Official voice could not be made. Please try again."
        super().__init__(msg)


async def synth_sarvam(text: str, voice_name: str, rate: str, pitch: str,
                       volume: str = "+0%") -> bytes:
    """Sarvam Bulbul official TTS -> MP3 bytes.

    REST stream endpoint (raw MP3, no base64). Text is chunked under the
    2,500-character request limit at sentence/clause boundaries and the
    MP3 parts joined in order. Speed/pitch/volume and Auto Emotion reach
    Sarvam as pace (0.5-2.0), pitch (-0.5..0.5) and loudness (0.1-2.5).
    No silent fallback: if credit/key fails while Sarvam is ON, the user
    gets a clear error instead of unofficial test voice sold as official.
    The owner can switch Sarvam OFF in Owner Dashboard to use test voice.
    """
    pace = _clamp(1 + _parse_pct(rate, 0) / 100, 0.5, 2.0)
    pitch_value = _clamp(_parse_hz(pitch, 0) / 100, -0.5, 0.5)
    loudness = _clamp(1 + _parse_pct(volume, 0) / 100, 0.1, 2.5)
    chunks = _split_long_segment(text, limit=2400) or [text]
    headers = {
        "api-subscription-key": SARVAM_API_KEY,
        "Content-Type": "application/json",
        "Accept": "audio/mpeg",
    }
    audio = bytearray()
    timeout = ClientTimeout(total=90)
    async with ClientSession(timeout=timeout) as session:
        for chunk in chunks:
            payload = {
                "text": chunk,
                "language_code": VOICE_LANG[voice_name],
                "model": SARVAM_MODEL,
                "speaker": SARVAM_SPEAKERS[voice_name],
                "pace": round(pace, 3),
                "pitch": round(pitch_value, 3),
                "loudness": round(loudness, 3),
                "speech_sample_rate": 24000,
                "output_audio_codec": "mp3",
                "enable_preprocessing": True,
            }
            async with session.post(
                    "https://api.sarvam.ai/text-to-speech/stream",
                    json=payload, headers=headers) as r:
                body = await r.read()
                if r.status != 200:
                    log.warning("Sarvam TTS failed status=%s", r.status)
                    raise SarvamError(r.status)
                if not body:
                    raise SarvamError(502)
                audio.extend(body)
    return bytes(audio)


async def synth_azure(text: str, voice_id: str, rate: str, pitch: str,
                      volume: str = "+0%") -> bytes:
    lang = "-".join(voice_id.split("-")[:2])
    safe_text = (text.replace("&", "&amp;").replace("<", "&lt;")
                 .replace(">", "&gt;"))
    ssml = (
        f"<speak version='1.0' xml:lang='{lang}'>"
        f"<voice name='{voice_id}'>"
        f"<prosody rate='{rate}' pitch='{pitch}' volume='{volume}'>"
        f"{safe_text}</prosody>"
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


async def synth_edge_test(text: str, voice_id: str, rate: str, pitch: str,
                          volume: str = "+0%") -> bytes:
    import edge_tts  # unofficial test-mode client

    proxy = os.environ.get("https_proxy") or os.environ.get("HTTPS_PROXY") or None
    comm = edge_tts.Communicate(text, voice_id, rate=rate, pitch=pitch,
                                volume=volume, proxy=proxy)
    audio = bytearray()
    async for chunk in comm.stream():
        if chunk["type"] == "audio":
            audio.extend(chunk["data"])
    if not audio:
        raise RuntimeError("No audio received from voice service")
    return bytes(audio)


async def synthesize(text: str, voice_name: str, rate: str, pitch: str,
                     volume: str = "+0%"):
    """One synthesis through the configured voice service -> (audio, mode)."""
    voice_id = VOICES[voice_name]
    if await _sarvam_enabled():
        return await synth_sarvam(text, voice_name, rate, pitch, volume), \
            "sarvam-official"
    if AZURE_KEY and AZURE_REGION:
        return await synth_azure(text, voice_id, rate, pitch, volume), "azure-official"
    return await synth_edge_test(text, voice_id, rate, pitch, volume), "edge-test-unofficial"


# --- Auto Emotion: read the story's feeling, voice it naturally ----------
# Every artist is "told" the same thing by default: follow the emotion in
# the text. The text is split into narration / dialogue segments, each
# segment's emotion is detected (English, Bangla and Hindi words, plus
# punctuation), and pitch / rate / volume follow that emotion. A user's
# own instruction always wins over Auto Emotion. Bangla prosody changes
# are deliberately gentle (roughly half strength, tightly capped) so the
# Bangla voices stay natural; English keeps the full range.
EMOTION_PROSODY = {
    # emotion: (pitch Hz, rate %, volume %, pause level)
    "happy":    (12, 8, 10, 0),
    "sad":      (-12, -8, -12, 1),
    "angry":    (7, 10, 24, 0),
    "fear":     (-10, -7, -8, 2),
    "surprise": (16, 10, 12, 0),
    "calm":     (-6, -7, -10, 1),
    "neutral":  (0, 0, 0, 0),
}
EMOTION_WORDS = {
    "happy": (
        "happy happily joy joyful cheerful laughed laughing laughter smile "
        "smiled smiling delighted wonderful hooray yay celebrate celebration "
        "খুশি খুশিতে আনন্দ আনন্দে হাসি হেসে হাসল হাসছিল হাসতে মজা মজার "
        "উল্লাস উৎসব ধন্যবাদ বাহ চমৎকার দারুণ "
        "खुश खुशी हँसी हँसकर हँसते मुस्कान आनंद मज़ा मजा बधाई वाह शानदार"
    ).split(),
    "sad": (
        "sad sadly sorrow cried crying tears tearful lonely grief unhappy "
        "miserable wept sobbed heartbroken "
        "দুঃখ দুঃখে কান্না কাঁদল কাঁদছিল কাঁদতে কাঁদো কেঁদে চোখের জল বিষণ্ণ একা একলা "
        "কষ্ট কষ্টে মন খারাপ হায় আফসোস "
        "दुख दुखी रोया रोई रोते आँसू आंसू उदास अकेला अकेली तकलीफ अफसोस"
    ).split(),
    "angry": (
        "angry angrily furious shouted shouting yelled rage scolded "
        "রাগ রাগে রেগে চিৎকার ধমক ধমকে বকল বকুনি ক্রোধ ক্ষেপে "
        "गुस्सा गुस्से चिल्लाया चिल्लाई डाँटा डांटा नाराज़ नाराज"
    ).split(),
    "fear": (
        "afraid scared frightened fear fearful terrified trembling horror "
        "ghost ghosts dark darkness danger dangerous trap trapped "
        "ভয় ভয়ে ভীত আতঙ্ক কাঁপছিল কাঁপতে ভূত অন্ধকার বিপদ ফাঁদ ফাঁদে "
        "ডর ডরে ভয়ংকর "
        "डर डरा डरी डरकर भूत अंधेरा अँधेरा खतरा जाल काँप काँपते"
    ).split(),
    "surprise": (
        "suddenly surprised surprise amazed astonished wow oh no what "
        "হঠাৎ অবাক বিস্ময় চমকে ওমা আরে একি সত্যি "
        "अचानक हैरान आश्चर्य अरे वाह क्या सच"
    ).split(),
    "calm": (
        "calm calmly quietly gently peaceful peace slowly softly "
        "শান্ত শান্তভাবে ধীরে ধীরে আস্তে নরম মৃদু চুপচাপ নিশ্চিন্ত "
        "शांत शांति धीरे धीरे आराम से चुपचाप"
    ).split(),
}
_EMOTION_NEGATORS = ("not", "never", "no", "না", "নয়", "নেই", "नहीं", "मत", "ना")
_DIALOGUE_RE = re.compile(
    r"[\"“«]([^\"”»]{1,600})[\"”»]|[‘']([^‘’']{2,600})[’']")
_SENTENCE_RE = re.compile(r"[^।.!?…]+(?:[।.!?…]+|$)")


def _emotion_scores(text: str) -> dict:
    t = " " + re.sub(r"\s+", " ", text.lower()) + " "
    scores = {}
    for emotion, words in EMOTION_WORDS.items():
        score = 0
        for word in words:
            start = 0
            while True:
                idx = t.find(word, start)
                if idx < 0:
                    break
                before = t[max(0, idx - 18):idx]
                after = t[idx + len(word):idx + len(word) + 18]
                negated = any(
                    re.search(r"(?:^|\s)" + re.escape(n) + r"\s*$", before) or
                    re.match(r"\s*" + re.escape(n) + r"(?:\s|[।,.!?]|$)", after)
                    for n in _EMOTION_NEGATORS)
                if not negated:
                    score += 2 if len(word) > 3 else 1
                start = idx + len(word)
        if score:
            scores[emotion] = score
    # Punctuation speaks too: "!" lifts, "?" wonders, "…" hesitates.
    if "!" in text:
        scores["surprise"] = scores.get("surprise", 0) + 2
        scores["happy"] = scores.get("happy", 0) + 1
    if "?" in text:
        scores["surprise"] = scores.get("surprise", 0) + 2
    if "…" in text or "..." in text:
        scores["calm"] = scores.get("calm", 0) + 1
        scores["sad"] = scores.get("sad", 0) + 1
    return scores


def detect_emotion(text: str, context: str = "") -> str:
    """Strongest emotion in a segment; nearby narration can colour dialogue."""
    scores = _emotion_scores(text)
    if context:
        for emotion, score in _emotion_scores(context).items():
            scores[emotion] = scores.get(emotion, 0) + score * 0.75
    if not scores:
        return "neutral"
    # Deterministic tie-break: stronger feelings first.
    order = ["angry", "fear", "sad", "happy", "surprise", "calm"]
    return max(scores, key=lambda e: (scores[e], -order.index(e)))


def _split_long_segment(text: str, limit: int = 280):
    if len(text) <= limit:
        return [text]
    pieces, buf = [], ""
    for clause in re.split(r"(?<=[,;:—–])\s+", text):
        while len(clause) > limit:
            cut = clause.rfind(" ", 0, limit)
            if cut < limit * 0.4:
                cut = limit
            piece, clause = clause[:cut].strip(), clause[cut:].strip()
            if buf and len(buf) + 1 + len(piece) > limit:
                pieces.append(buf)
                buf = ""
            buf = (buf + " " + piece).strip()
            if len(buf) >= limit:
                pieces.append(buf)
                buf = ""
        if buf and len(buf) + 1 + len(clause) > limit:
            pieces.append(buf)
            buf = ""
        buf = (buf + " " + clause).strip()
    if buf:
        pieces.append(buf)
    return [p for p in pieces if p]


def emotion_segments(text: str):
    """Split story text into [{text, emotion, dialogue}] segments.

    Quoted dialogue keeps its character's emotion (helped by the
    narration around it, e.g. 'he cried, "..."'); narration follows
    its own feeling. Adjacent segments with the same emotion merge.
    """
    raw = re.sub(r"[ \t]+", " ", str(text or "")).strip()
    if not raw:
        return []
    # First pass: dialogue spans vs narration, in order.
    spans, pos = [], 0
    for m in _DIALOGUE_RE.finditer(raw):
        if m.start() > pos:
            spans.append((raw[pos:m.start()], False))
        spans.append(((m.group(1) or m.group(2) or "").strip(), True))
        pos = m.end()
    if pos < len(raw):
        spans.append((raw[pos:], False))
    # Second pass: sentences inside narration; dialogue stays whole
    # (split only when very long).
    pieces = []
    for span, dialogue in spans:
        span = span.strip(" \n")
        if not span:
            continue
        if dialogue:
            for piece in _split_long_segment(span):
                pieces.append({"text": piece, "dialogue": True})
        else:
            for sentence in _SENTENCE_RE.findall(span):
                sentence = sentence.strip()
                if not sentence:
                    continue
                for piece in _split_long_segment(sentence):
                    pieces.append({"text": piece, "dialogue": False})
    if not pieces:
        pieces = [{"text": raw, "dialogue": False}]
    # Emotion per piece, with neighbouring narration as dialogue context
    # and a gentle carry-over so a feeling does not switch off mid-scene.
    previous = "neutral"
    for i, piece in enumerate(pieces):
        emotion = detect_emotion(piece["text"])
        if piece["dialogue"]:
            scores = _emotion_scores(piece["text"])
            if i > 0 and not pieces[i - 1]["dialogue"]:
                for e, v in _emotion_scores(pieces[i - 1]["text"]).items():
                    scores[e] = scores.get(e, 0) + v * 0.9
            if i + 1 < len(pieces) and not pieces[i + 1]["dialogue"]:
                for e, v in _emotion_scores(pieces[i + 1]["text"]).items():
                    scores[e] = scores.get(e, 0) + v * 0.3
            if scores:
                order = ["angry", "fear", "sad", "happy", "surprise", "calm"]
                emotion = max(scores,
                              key=lambda e: (scores[e], -order.index(e)))
        if emotion == "neutral" and previous != "neutral" and (
                piece["dialogue"] or len(piece["text"]) <= 90):
            emotion = previous
            piece["carried"] = True
        piece["emotion"] = emotion
        if emotion != "neutral":
            previous = emotion
    # Merge neighbours that would sound the same anyway.
    merged = []
    for piece in pieces:
        if (merged and merged[-1]["emotion"] == piece["emotion"]
                and merged[-1]["dialogue"] == piece["dialogue"]
                and len(merged[-1]["text"]) + 1 + len(piece["text"]) <= 420):
            merged[-1]["text"] += " " + piece["text"]
        else:
            merged.append(dict(piece))
    return merged


def _clamp(value, lo, hi):
    return max(lo, min(hi, value))


def _parse_pct(value, default=0):
    try:
        return int(re.sub(r"[^-\d]", "", str(value)) or default)
    except (TypeError, ValueError):
        return default


def _parse_hz(value, default=0):
    try:
        return int(re.sub(r"[^-\d]", "", str(value)) or default)
    except (TypeError, ValueError):
        return default


def _fmt_pct(value):
    return f"{int(round(value)):+d}%"


def _fmt_hz(value):
    return f"{int(round(value)):+d}Hz"


def prosody_for(lang: str, base_rate_pct: int, base_pitch_hz: int,
                pitch_delta: int, rate_delta: int, vol_delta: int,
                intensity: float = 1.0):
    """Combine base voice settings with an emotion/instruction delta.

    Bangla changes are halved and tightly capped so the voice stays
    natural; other languages use the full delta.
    """
    if lang == "bn":
        pitch_delta = _clamp(pitch_delta * 0.45 * intensity, -6, 6)
        rate_delta = _clamp(rate_delta * 0.5 * intensity, -5, 5)
        vol_delta = _clamp(vol_delta * 0.5 * intensity, -8, 8)
    else:
        pitch_delta = _clamp(pitch_delta * intensity, -20, 22)
        rate_delta = _clamp(rate_delta * intensity, -14, 14)
        vol_delta = _clamp(vol_delta * intensity, -30, 30)
    rate = _clamp(base_rate_pct + rate_delta, -50, 50)
    pitch = _clamp(base_pitch_hz + pitch_delta, -45, 50)
    volume = _clamp(vol_delta, -40, 35)
    return _fmt_pct(rate), _fmt_hz(pitch), _fmt_pct(volume)


def instruction_deltas(style):
    """User instruction style from the page, or None if none was given."""
    if not isinstance(style, dict):
        return None
    labels = style.get("labels") or []
    pitch = _clamp(_parse_hz(style.get("pitch", 0)), -40, 45)
    rate = _clamp(_parse_pct(style.get("rate", 0)), -40, 40)
    vol = _clamp(_parse_pct(style.get("vol", 0)), -45, 35)
    try:
        pause = _clamp(int(style.get("pause", 0)), 0, 2)
    except (TypeError, ValueError):
        pause = 0
    if not labels and not (pitch or rate or vol or pause):
        return None
    return pitch, rate, vol, pause


async def synthesize_emotional(text: str, voice_name: str, lang: str,
                               base_rate_pct: int, base_pitch_hz: int,
                               auto_emotion: bool, style):
    """Synthesize with story emotion (or the user's instruction).

    Returns (audio_bytes, mode, emotion_summary). Segments are made
    a few at a time and joined in order into one MP3.
    """
    deltas = instruction_deltas(style)
    if deltas is not None:
        # The user's own instruction has priority over Auto Emotion.
        pitch, rate, vol, _pause = deltas
        r, p, v = prosody_for(lang, base_rate_pct, base_pitch_hz,
                              pitch, rate, vol)
        audio, mode = await synthesize(text, voice_name, r, p, v)
        return audio, mode, "instruction"
    if not auto_emotion:
        r, p, v = prosody_for(lang, base_rate_pct, base_pitch_hz, 0, 0, 0)
        audio, mode = await synthesize(text, voice_name, r, p, v)
        return audio, mode, "off"
    segments = emotion_segments(text)
    if len(segments) <= 1:
        emotion = segments[0]["emotion"] if segments else "neutral"
        pitch, rate, vol, _pause = EMOTION_PROSODY[emotion]
        intensity = 1.2 if segments and segments[0]["dialogue"] else 1.0
        r, p, v = prosody_for(lang, base_rate_pct, base_pitch_hz,
                              pitch, rate, vol, intensity)
        audio, mode = await synthesize(text, voice_name, r, p, v)
        return audio, mode, emotion
    sem = asyncio.Semaphore(3)

    async def make(segment):
        pitch, rate, vol, _pause = EMOTION_PROSODY[segment["emotion"]]
        intensity = 1.25 if segment["dialogue"] else 1.0
        if segment.get("carried"):
            intensity *= 0.6
        if segment["dialogue"] and segment["emotion"] == "neutral":
            pitch, rate, vol = 4, 2, 4  # a character speaking, gently lifted
        r, p, v = prosody_for(lang, base_rate_pct, base_pitch_hz,
                              pitch, rate, vol, intensity)
        async with sem:
            try:
                return await synthesize(segment["text"], voice_name, r, p, v)
            except Exception:
                await asyncio.sleep(0.6)
                return await synthesize(segment["text"], voice_name, r, p, v)

    results = await asyncio.gather(*(make(s) for s in segments))
    audio = b"".join(item[0] for item in results)
    mode = results[0][1]
    counts = {}
    for segment in segments:
        counts[segment["emotion"]] = counts.get(segment["emotion"], 0) + 1
    summary = ",".join(f"{k}:{counts[k]}" for k in sorted(counts))
    return audio, mode, summary



# --- Voice-artist samples: fixed text per artist, generated ONCE and cached ---
# Clicking an artist used to re-synthesize the same sample every time, so the
# voice arrived 3-4 seconds after the tap. Now each of the 15 samples is made
# once (warmed up in the background at startup, English first because the home
# page opens in English), kept in memory, and served with long-lived HTTP
# cache headers so the browser/CDN also keep it. Only these canonical
# (language, voice) pairs exist on /api/sample - no arbitrary text - so the
# endpoint cannot be used as free custom TTS and needs no quota.
SAMPLE_RATE = "-4%"
SAMPLE_RATE_BN = "-2%"  # Bangla artists: gentler pace, more natural
SAMPLE_PITCH_HZ = {"Anjali": 16, "Arjun": -16, "Mou": 0, "Kavita": 0}  # matches the page's pitchHz
SAMPLE_TEXTS = {
    ("en", "Neerja"): "Hello! I am Neerja. I will read your text just like this.",
    ("en", "Aria"): "Hello! I am Aria. I will read your text just like this.",
    ("en", "Prabhat"): "Hello! I am Prabhat. I will read your text just like this.",
    ("en", "Guy"): "Hello! I am Guy. I will read your text just like this.",
    ("en", "Sonia"): "Hello! I am Sonia. I will read your text just like this.",
    ("bn", "Tanisha"): "আসসালামু আলাইকুম! আমি তনিশা। আপনার লেখা আমি এভাবেই পড়ে শোনাব।",
    ("bn", "Nabanita"): "আসসালামু আলাইকুম! আমি নবনীতা। আপনার লেখা আমি এভাবেই পড়ে শোনাব।",
    ("bn", "Bashkar"): "আসসালামু আলাইকুম! আমি ভাস্কর। আপনার লেখা আমি এভাবেই পড়ে শোনাব।",
    ("bn", "Pradeep"): "আসসালামু আলাইকুম! আমি প্রদীপ। আপনার লেখা আমি এভাবেই পড়ে শোনাব।",
    ("bn", "Mou"): "আসসালামু আলাইকুম! আমি মৌ। আপনার লেখা আমি এভাবেই পড়ে শোনাব।",
    ("hi", "Swara"): "नमस्ते! मैं स्वरा हूँ। आपका लिखा मैं ऐसे ही पढ़कर सुनाऊँगी।",
    ("hi", "Anjali"): "नमस्ते! मैं अंजलि हूँ। आपका लिखा मैं ऐसे ही पढ़कर सुनाऊँगी।",
    ("hi", "Madhur"): "नमस्ते! मैं मधुर हूँ। आपका लिखा मैं ऐसे ही पढ़कर सुनाऊँगा।",
    ("hi", "Arjun"): "नमस्ते! मैं अर्जुन हूँ। आपका लिखा मैं ऐसे ही पढ़कर सुनाऊँगा।",
    ("hi", "Kavita"): "नमस्ते! मैं कविता हूँ। आपका लिखा मैं ऐसे ही पढ़कर सुनाऊँगी।",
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
    rate = SAMPLE_RATE_BN if lang == "bn" else SAMPLE_RATE
    return (lang, voice_name, digest, rate, pitch,
            _sarvam_setting["generation"])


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
    if await _sarvam_enabled():
        # Do not spend Sarvam credit warming 15 samples on every restart;
        # each sample is made once on first tap, then cached.
        log.info("sample warm-up skipped: Sarvam official voice is on")
        return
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
    # Logged-in generation (guest:false, or any session token sent) is
    # checked server-side: a disabled account cannot generate, even with
    # an old session token. Guests keep the daily free quota.
    session_email = _session_email(request)
    free_reservation = None
    free_used_after = None
    free_reset_at = None
    if data.get("guest", True) is False or session_email:
        if not session_email:
            return web.json_response(
                {"error": "Please log in again."}, status=401)
        if _db_configured():
            try:
                account = await _db_get_user(session_email)
            except DatabaseError:
                return web.json_response(
                    {"error": "Account service is busy. Please try again."},
                    status=502)
            if not account:
                return web.json_response(
                    {"error": "Please log in again."}, status=401)
            if _is_disabled(account):
                return _disabled_response()
            account_plan = str(account.get("plan") or "free").lower()
            if account_plan == "free" and session_email not in OWNER_EMAILS:
                try:
                    allowed, free_used_after, free_reset_at, \
                        free_reservation = await _reserve_free_chars(
                            account, len(text))
                except DatabaseError:
                    return web.json_response(
                        {"error": "Account service is busy. Please try again."},
                        status=502)
                if not allowed:
                    return web.json_response(
                        {"error": "Free plan limit reached: 20,000 characters "
                                  "per day (about 30 minutes). It resets "
                                  "every 24 hours; upgrade for more.",
                         "code": "free_daily_limit",
                         "charsLimit": FREE_DAILY_CHARS,
                         "charsUsedToday": free_used_after,
                         "usageResetAt": free_reset_at.isoformat()
                         if free_reset_at else None}, status=429)
    elif not check_quota(ip, len(text)):
        return web.json_response(
            {"error": "Free daily limit finished. Please log in / upgrade."}, status=429
        )
    # Base settings (speed + the artist's own tone) stay separate from
    # emotion/instruction deltas, so nothing is applied twice. Older
    # clients that only send rate/pitchHz keep working as before.
    lang = str(data.get("lang") or VOICES[voice_name].split("-")[0]).lower()
    if lang not in ("en", "bn", "hi"):
        lang = VOICES[voice_name].split("-")[0]
    if "baseRatePct" in data or "basePitchHz" in data:
        base_rate = _clamp(_parse_pct(data.get("baseRatePct"), -4), -50, 50)
        base_pitch = _clamp(_parse_hz(data.get("basePitchHz"), 0), -45, 50)
    else:
        base_rate = _clamp(_parse_pct(data.get("rate"), -4), -50, 50)
        base_pitch = _parse_hz(data.get("pitch") or
                               PITCH_SHIFT.get(voice_name, "+0Hz"))
        base_pitch += _clamp(_parse_hz(data.get("pitchHz"), 0), -60, 60)
    auto_emotion = data.get("autoEmotion", True)
    auto_emotion = auto_emotion is not False and str(auto_emotion).lower() != "false"
    style = data.get("instructionStyle")
    text = fix_bangla(text)
    try:
        audio, mode, emotion = await synthesize_emotional(
            text, voice_name, lang, base_rate, base_pitch,
            auto_emotion, style)
    except Exception as e:  # noqa: BLE001
        if free_reservation:
            try:
                await _db_update_user(session_email, free_reservation)
            except Exception:  # noqa: BLE001 - best-effort refund
                log.warning("Free usage rollback failed")
        return web.json_response({"error": str(e)}, status=502)
    headers = {"X-Voice-Mode": mode, "Cache-Control": "no-store",
               "X-Auto-Emotion": emotion}
    if free_used_after is not None:
        headers.update({
            "X-Plan": "free",
            "X-Chars-Limit": str(FREE_DAILY_CHARS),
            "X-Chars-Used-Today": str(free_used_after),
        })
        if free_reset_at:
            headers["X-Usage-Reset-At"] = free_reset_at.isoformat()
    return web.Response(body=audio, content_type="audio/mpeg", headers=headers)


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
            "build": BUILD_ID,
            "mode": ("sarvam-official" if await _sarvam_enabled()
                     else "azure-official" if (AZURE_KEY and AZURE_REGION)
                     else "edge-test-unofficial"),
            "sarvamConfigured": bool(SARVAM_API_KEY),
            "sarvamEnabled": await _sarvam_enabled(),
            "voices": list(VOICES.keys()),
            "samplesCached": len(_sample_cache),
            "otpEmailConfigured": _otp_configured(),
            "databaseConfigured": _db_configured(),
            "emailPasswordConfigured": _email_auth_configured(),
            "googleConfigured": _google_configured(),
            "razorpayConfigured": _razorpay_configured(),
            "webhookConfigured": bool(RAZORPAY_WEBHOOK_SECRET),
            "paypal": {"email": PAYPAL_EMAIL, "currency": "USD",
                       "plans": PAYPAL_PLANS,
                       "paymentsRecorded": len(paypal_payments)},
        }
    )


# --- Razorpay checkout: order -> Checkout.js -> verify -> auto-activate ---
# The browser only ever sees the public key ID and the order ID. Amount,
# currency, plan and account email are re-checked on the server against
# Razorpay's own payment/order records before any plan is turned on, and
# the payments table's unique provider_txn_id makes verify + webhook
# retries idempotent (a duplicate never extends the plan twice).


class RazorpayError(Exception):
    pass


def _razorpay_configured() -> bool:
    return bool(RAZORPAY_KEY_ID and RAZORPAY_KEY_SECRET)


def _razorpay_checkout_signature_valid(order_id, payment_id, signature,
                                       secret=None) -> bool:
    secret = RAZORPAY_KEY_SECRET if secret is None else secret
    if not (secret and order_id and payment_id and signature):
        return False
    expected = hmac.new(
        secret.encode(), f"{order_id}|{payment_id}".encode(),
        hashlib.sha256).hexdigest()
    return hmac.compare_digest(str(signature), expected)


def _razorpay_webhook_signature_valid(body: bytes, signature,
                                      secret=None) -> bool:
    secret = RAZORPAY_WEBHOOK_SECRET if secret is None else secret
    if not (secret and signature):
        return False
    expected = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(str(signature), expected)


async def _razorpay_api(method: str, path: str, payload=None) -> dict:
    """One Razorpay API call with HTTP Basic auth (key ID + secret)."""
    if not _razorpay_configured():
        raise RazorpayError("Razorpay is not configured")
    auth = base64.b64encode(
        f"{RAZORPAY_KEY_ID}:{RAZORPAY_KEY_SECRET}".encode()).decode()
    try:
        async with ClientSession(timeout=ClientTimeout(total=20)) as session:
            async with session.request(
                    method, f"{RAZORPAY_API_BASE}{path}", json=payload,
                    headers={"Authorization": f"Basic {auth}",
                             "Content-Type": "application/json"}) as r:
                text = await r.text()
                if r.status not in (200, 201):
                    # Status only in the log: never the body or credentials.
                    log.warning("Razorpay API failed method=%s path=%s "
                                "status=%s", method, path, r.status)
                    raise RazorpayError(f"Razorpay HTTP {r.status}")
                data = json.loads(text) if text else {}
                return data if isinstance(data, dict) else {}
    except RazorpayError:
        raise
    except Exception as e:  # noqa: BLE001
        log.warning("Razorpay API error method=%s path=%s type=%s",
                    method, path, type(e).__name__)
        raise RazorpayError("Razorpay request failed") from e


def _validate_razorpay_payment(payment: dict, order: dict = None):
    """Check a Razorpay payment against our plans. Returns (plan_key,
    account_email, plan_info) or raises ValueError with a safe reason."""
    if not isinstance(payment, dict):
        raise ValueError("payment record missing")
    order = order if isinstance(order, dict) else {}
    # Order notes are authoritative (we set them at order creation); fall
    # back to payment notes when the order record was not fetched.
    notes = order.get("notes") or payment.get("notes") or {}
    if not isinstance(notes, dict):
        notes = {}
    if str(notes.get("site") or "") != RAZORPAY_SITE_ID:
        raise ValueError("payment is not for this site")
    plan_key = str(notes.get("plan") or "").strip().lower()
    plan_info = RAZORPAY_PLANS.get(plan_key)
    if plan_info is None:
        raise ValueError("unknown plan")
    email = str(notes.get("account_email") or "").strip().lower()
    if not EMAIL_RE.match(email):
        raise ValueError("account email missing")
    if str(payment.get("status") or "") != "captured":
        raise ValueError("payment is not captured")
    if str(payment.get("currency") or "") != "INR":
        raise ValueError("currency is not INR")
    try:
        amount = int(payment.get("amount"))
    except (TypeError, ValueError):
        raise ValueError("amount missing")
    if amount != plan_info["amount_paise"]:
        raise ValueError("amount does not match the plan")
    if order:
        if str(order.get("currency") or "") != "INR":
            raise ValueError("order currency is not INR")
        try:
            order_amount = int(order.get("amount"))
        except (TypeError, ValueError):
            raise ValueError("order amount missing")
        if order_amount != plan_info["amount_paise"]:
            raise ValueError("order amount does not match the plan")
        if str(order.get("id") or "") != str(payment.get("order_id") or ""):
            raise ValueError("payment does not belong to the order")
    if not str(payment.get("id") or ""):
        raise ValueError("payment id missing")
    if not str(payment.get("order_id") or ""):
        raise ValueError("order id missing")
    return plan_key, email, plan_info


async def _db_get_payment_by_txn(provider_txn_id: str):
    rows = await _db_request(
        "GET", "payments",
        params={"select": "*", "provider_txn_id": f"eq.{provider_txn_id}",
                "limit": "1"})
    return rows[0] if rows else None


async def _activate_razorpay_payment(payment: dict, order: dict = None,
                                     now=None) -> dict:
    """Record a captured Razorpay payment and turn the plan on for
    30 days. Idempotent: the same payment ID activates only once, so a
    checkout verify followed by a webhook (or webhook retries) cannot
    extend the plan twice."""
    plan_key, email, plan_info = _validate_razorpay_payment(payment, order)
    payment_id = str(payment["id"])
    existing = await _db_get_payment_by_txn(payment_id)
    if existing:
        return {"duplicate": True, "plan": plan_key, "email": email,
                "planUntil": None}
    user = await _db_get_user(email)
    if not user:
        raise ValueError("account not found")
    if _is_disabled(user):
        raise ValueError("account is disabled")
    now = now or datetime.now(timezone.utc)
    plan_until = now + timedelta(days=30)
    inserted = await _db_insert_payment({
        "user_id": user.get("id"),
        "provider": "razorpay",
        "provider_txn_id": payment_id,
        "buyer_email": str(payment.get("email") or email),
        "account_email": email,
        "razorpay_payment_id": payment_id,
        "razorpay_order_id": str(payment["order_id"]),
        "amount_paise": plan_info["amount_paise"],
        "amount_inr": plan_info["amount_inr"],
        "plan": plan_key,
        "status": "captured",
    })
    if inserted is None:
        # Lost a race with the webhook/verify twin: already recorded.
        return {"duplicate": True, "plan": plan_key, "email": email,
                "planUntil": None}
    try:
        updated = await _db_update_user(email, {
            "plan": plan_key,
            "chars_limit": plan_info["chars"],
            "plan_started_at": now.isoformat(),
            "plan_until": plan_until.isoformat(),
        })
    except DatabaseError:
        # Roll the claim back so Razorpay's retry can activate properly
        # instead of being swallowed as a duplicate.
        try:
            await _db_request(
                "DELETE", "payments",
                params={"provider_txn_id": f"eq.{payment_id}"})
        except DatabaseError:
            pass
        raise
    return {"duplicate": False, "plan": plan_key, "email": email,
            "planUntil": plan_until.isoformat(),
            "user": _public_user(updated) if updated else None}


async def _fetch_razorpay_payment_and_order(payment_id: str):
    """Fetch Razorpay's own payment + order records; capture first if the
    payment is only authorized (dashboard auto-capture off)."""
    payment = await _razorpay_api("GET", f"/payments/{payment_id}")
    if str(payment.get("status") or "") == "authorized":
        payment = await _razorpay_api(
            "POST", f"/payments/{payment_id}/capture",
            {"amount": payment.get("amount"),
             "currency": payment.get("currency") or "INR"})
    order = {}
    order_id = str(payment.get("order_id") or "")
    if order_id:
        order = await _razorpay_api("GET", f"/orders/{order_id}")
    return payment, order


def _razorpay_unavailable() -> web.Response:
    return web.json_response(
        {"error": "Razorpay payment is not available yet. "
                  "Please use the UPI QR below.",
         "code": "razorpay_unavailable"}, status=503)


async def handle_razorpay_order(request: web.Request) -> web.Response:
    """Create a Razorpay order for the logged-in user's selected plan."""
    email = _session_email(request)
    if not email:
        return web.json_response(
            {"error": "Please log in first, then pay for your plan."},
            status=401)
    if not _razorpay_configured():
        return _razorpay_unavailable()
    data = await _json_body(request) or {}
    plan_key = str(data.get("plan") or "").strip().lower()
    plan_info = RAZORPAY_PLANS.get(plan_key)
    if plan_info is None:
        return web.json_response({"error": "Choose a valid plan."},
                                 status=400)
    if not _db_configured():
        return web.json_response(
            {"error": "Accounts are not ready yet. Please try again later."},
            status=503)
    try:
        user = await _db_get_user(email)
    except DatabaseError:
        return web.json_response(
            {"error": "Could not check your account. Please try again."},
            status=502)
    if not user:
        return web.json_response(
            {"error": "Please log in again, then pay for your plan."},
            status=401)
    if _is_disabled(user):
        return _disabled_response()
    receipt = (f"aivoice-{plan_key}-{int(time.time())}-"
               f"{secrets.token_hex(3)}")[:40]
    try:
        order = await _razorpay_api("POST", "/orders", {
            "amount": plan_info["amount_paise"],
            "currency": "INR",
            "receipt": receipt,
            "payment_capture": 1,
            "notes": {
                "account_email": email,
                "plan": plan_key,
                "site": RAZORPAY_SITE_ID,
            },
        })
    except RazorpayError:
        return web.json_response(
            {"error": "Could not start Razorpay payment. "
                      "Please try again, or use the UPI QR below."},
            status=502)
    if not order.get("id"):
        return web.json_response(
            {"error": "Could not start Razorpay payment. "
                      "Please try again, or use the UPI QR below."},
            status=502)
    return web.json_response({
        "ok": True,
        "keyId": RAZORPAY_KEY_ID,
        "orderId": order["id"],
        "amount": plan_info["amount_paise"],
        "currency": "INR",
        "plan": plan_key,
        "name": "AI Voice",
        "description": plan_info["name"] + " — 30 days",
        "prefill": {"email": email,
                    "name": str(user.get("name") or "")},
    })


async def handle_razorpay_verify(request: web.Request) -> web.Response:
    """Verify a Checkout.js success signature, re-check the payment with
    Razorpay, then auto-activate the logged-in user's plan."""
    email = _session_email(request)
    if not email:
        return web.json_response(
            {"error": "Please log in first, then pay for your plan."},
            status=401)
    if not _razorpay_configured():
        return _razorpay_unavailable()
    data = await _json_body(request) or {}
    order_id = str(data.get("razorpay_order_id") or "").strip()
    payment_id = str(data.get("razorpay_payment_id") or "").strip()
    signature = str(data.get("razorpay_signature") or "").strip()
    if not _razorpay_checkout_signature_valid(order_id, payment_id,
                                              signature):
        return web.json_response(
            {"error": "Payment could not be verified. If money was "
                      "deducted, your plan will still turn on "
                      "automatically in a few minutes."}, status=400)
    try:
        payment, order = await _fetch_razorpay_payment_and_order(payment_id)
    except RazorpayError:
        return web.json_response(
            {"error": "Payment received, but confirmation is delayed. "
                      "Your plan will turn on automatically in a few "
                      "minutes — please refresh your dashboard."},
            status=502)
    if str(payment.get("order_id") or "") != order_id:
        return web.json_response(
            {"error": "Payment could not be verified."}, status=400)
    try:
        result = await _activate_razorpay_payment(payment, order)
    except ValueError as e:
        log.warning("Razorpay verify rejected reason=%s", e)
        return web.json_response(
            {"error": "This payment does not match a plan on your "
                      "account. Please contact support with your "
                      "payment receipt."}, status=400)
    except DatabaseError:
        return web.json_response(
            {"error": "Payment received, but activation is delayed. "
                      "Your plan will turn on automatically in a few "
                      "minutes — please refresh your dashboard."},
            status=502)
    if result["email"] != email:
        # Signature + Razorpay records are valid, so the paying account
        # was activated; never hand its details to a different login.
        return web.json_response(
            {"error": "This payment belongs to a different account."},
            status=403)
    return web.json_response({
        "ok": True, "plan": result["plan"],
        "planUntil": result["planUntil"],
        "duplicate": result["duplicate"],
        "user": result.get("user"),
    })


async def handle_razorpay_webhook(request: web.Request) -> web.Response:
    """Razorpay webhook (payment.captured / order.paid). Verifies the
    webhook signature over the raw body, then runs the same idempotent
    activation as checkout verify. Served at both
    /api/payment/razorpay/webhook and the older /api/payment/webhook."""
    body = await request.read()
    if not RAZORPAY_WEBHOOK_SECRET:
        return web.json_response({"error": "Webhook secret not configured"},
                                 status=501)
    signature = request.headers.get("X-Razorpay-Signature", "")
    if not _razorpay_webhook_signature_valid(body, signature):
        return web.json_response({"error": "Bad signature"}, status=400)
    try:
        event = json.loads(body.decode("utf-8", "replace"))
    except Exception:  # noqa: BLE001
        return web.json_response({"error": "Bad payload"}, status=400)
    event_name = str(event.get("event") or "")
    if event_name not in ("payment.captured", "order.paid"):
        return web.json_response({"ok": True, "ignored": event_name})
    payload = event.get("payload") or {}
    payment = ((payload.get("payment") or {}).get("entity") or {})
    order = ((payload.get("order") or {}).get("entity") or {})
    if not payment.get("id"):
        return web.json_response({"ok": True, "ignored": "no payment"})
    # Webhook payment notes may not carry the order notes; fetch the
    # order record when they are missing (also confirms amount/notes).
    notes = order.get("notes") or payment.get("notes") or {}
    if not order and _razorpay_configured() and (
            not isinstance(notes, dict) or not notes.get("account_email")):
        try:
            _payment, order = await _fetch_razorpay_payment_and_order(
                str(payment["id"]))
            payment = _payment
        except RazorpayError:
            return web.json_response(
                {"error": "Could not confirm payment yet"}, status=500)
    try:
        result = await _activate_razorpay_payment(payment, order)
    except ValueError as e:
        # Wrong amount/plan/site: acknowledge so Razorpay stops retrying.
        log.warning("Razorpay webhook ignored reason=%s", e)
        return web.json_response({"ok": True, "ignored": str(e)})
    except DatabaseError:
        return web.json_response({"error": "db failed"}, status=500)
    return web.json_response({"ok": True, "plan": result["plan"],
                              "duplicate": result["duplicate"]})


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
                now = datetime.now(timezone.utc)
                await _db_update_user(account_email, {
                    "plan": record["plan"],
                    "chars_limit": record["chars"],
                    "plan_started_at": now.isoformat(),
                    "plan_until": (now + timedelta(days=30)).isoformat(),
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
<li><strong>Payments:</strong> Razorpay, PayPal and UPI apps handle your
payment details themselves. We do not receive your card number or UPI PIN.
We may see the payment amount, transaction ID and the email you paid from,
so your plan can be activated.</li>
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
<li>Free Plan: 20,000 characters per day after login (about 30 minutes of voice), resetting every 24 hours.</li>
<li>Starter Plan: 50,000 characters for 30 days; $10 by PayPal, or
&#8377;800 in India by Razorpay or UPI scanner.</li>
<li>Unlimited Plan: no character limit for 30 days; $20 by PayPal, or
&#8377;1,500 in India by Razorpay or UPI scanner.</li>
</ul>
<h2>Activation</h2>
<p>Razorpay payments activate your plan automatically for 30 days as soon
as the payment is confirmed. Direct UPI QR payments and PayPal payments
are activated manually: after paying, send the payment screenshot or
PayPal transaction ID to the seller and you will receive an activation
code to enter in the dashboard. Keep your payment receipt until your plan
is active.</p>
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
    # The whole app is this one page: never let a browser/proxy keep an old
    # copy, or fixes (e.g. new-text generation) seem not to arrive. A plain
    # refresh must always fetch the current page.
    return web.FileResponse(
        os.path.join(os.path.dirname(__file__), "public", "index.html"),
        headers={
            "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
            "Pragma": "no-cache",
            "Expires": "0",
            "X-App-Build": BUILD_ID,
        })


def create_app() -> web.Application:
    app = web.Application()
    app.router.add_get("/", handle_index)
    app.router.add_get("/privacy", handle_privacy)
    app.router.add_get("/terms", handle_terms)
    app.router.add_get("/robots.txt", handle_robots)
    app.router.add_get("/sitemap.xml", handle_sitemap)
    app.router.add_get("/api/health", handle_health)
    app.router.add_post("/api/tts", handle_tts)
    app.router.add_get("/api/owner/voice-settings",
                       handle_owner_voice_settings)
    app.router.add_post("/api/owner/voice-settings",
                        handle_owner_voice_settings)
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
    app.router.add_post("/api/owner/users/update", handle_owner_update_user)
    app.router.add_post("/api/payment/razorpay/order",
                        handle_razorpay_order)
    app.router.add_post("/api/payment/razorpay/verify",
                        handle_razorpay_verify)
    app.router.add_post("/api/payment/razorpay/webhook",
                        handle_razorpay_webhook)
    # Older webhook path, kept so an already-configured Razorpay
    # dashboard URL keeps working.
    app.router.add_post("/api/payment/webhook", handle_razorpay_webhook)
    app.router.add_post("/api/payment/paypal/ipn", handle_paypal_ipn)
    return app


def main() -> None:
    web.run_app(create_app(), host="0.0.0.0", port=PORT)


if __name__ == "__main__":
    main()
