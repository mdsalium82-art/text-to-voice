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
import hashlib
import hmac
import os
import re
import secrets
import time
from collections import defaultdict
from urllib.parse import parse_qs

from aiohttp import ClientSession, web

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
# --- Real email OTP (server-side; code is NEVER returned to the browser) ---
# Free sending via HTTPS API (Render free blocks SMTP ports 25/465/587):
#   Brevo (recommended): 300 emails/day free. Set BREVO_API_KEY + OTP_FROM_EMAIL
#   Resend (alternative): 3,000/month, 100/day free, needs verified domain.
#   Set RESEND_API_KEY + OTP_FROM_EMAIL.
BREVO_API_KEY = os.environ.get("BREVO_API_KEY", "").strip()
RESEND_API_KEY = os.environ.get("RESEND_API_KEY", "").strip()
OTP_FROM_EMAIL = os.environ.get("OTP_FROM_EMAIL", "").strip()
OTP_FROM_NAME = os.environ.get("OTP_FROM_NAME", "AI Voice").strip() or "AI Voice"
OTP_SECRET = os.environ.get("OTP_SECRET", "").strip()
OTP_TTL_SECONDS = int(os.environ.get("OTP_TTL_SECONDS", "300"))
OTP_RESEND_COOLDOWN = int(os.environ.get("OTP_RESEND_COOLDOWN", "30"))
OTP_MAX_ATTEMPTS = 5
otp_store = {}          # email -> {hash, expires, attempts, last_sent}
otp_send_log = defaultdict(list)  # email/ip -> [timestamps] rate limit
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
# --- Sign in with Google (free; Google Identity Services) ---
# Create a free Web OAuth client in Google Cloud Console and set
# GOOGLE_CLIENT_ID in Render. The client ID is public (it is sent to the
# browser); no client secret is needed for this ID-token flow. Add the live
# origin https://text-to-voice-78om.onrender.com to Authorized JavaScript
# origins in Google Cloud, or Google will refuse the button (origin_mismatch).
GOOGLE_CLIENT_ID = os.environ.get("GOOGLE_CLIENT_ID", "").strip()
AUTH_SECRET = os.environ.get("AUTH_SECRET", "").strip()
_EPHEMERAL_SESSION_SECRET = secrets.token_hex(32)

def _otp_secret() -> bytes:
    # Stable secret from env; fallback derives from API keys so restarts keep
    # verifying codes sent minutes earlier. Set OTP_SECRET in Render for best practice.
    raw = OTP_SECRET or BREVO_API_KEY or RESEND_API_KEY or "text-to-voice-otp"
    return hashlib.sha256(("otp:" + raw).encode()).digest()

def _otp_hash(email: str, code: str) -> str:
    return hmac.new(_otp_secret(), f"{email}:{code}".encode(), hashlib.sha256).hexdigest()

def _otp_configured() -> bool:
    return bool(OTP_FROM_EMAIL and (BREVO_API_KEY or RESEND_API_KEY))

def _google_configured() -> bool:
    return bool(GOOGLE_CLIENT_ID)

def _session_secret() -> bytes:
    # AUTH_SECRET (preferred) or OTP_SECRET keeps sessions valid across
    # restarts. Without either, an ephemeral secret is used: sessions simply
    # stop verifying after a restart instead of being forgeable from a
    # known default string.
    raw = AUTH_SECRET or OTP_SECRET or _EPHEMERAL_SESSION_SECRET
    return hashlib.sha256(("session:" + raw).encode()).digest()

def _make_session_token(email: str) -> str:
    exp = int(time.time()) + 30 * 24 * 3600
    payload = f"{email}.{exp}"
    sig = hmac.new(_session_secret(), payload.encode(), hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"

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

async def _send_otp_email(email: str, code: str) -> None:
    subject = f"Your AI Voice verification code: {code}"
    text = (f"Your AI Voice verification code is {code}.\n\n"
            f"It expires in {OTP_TTL_SECONDS // 60} minutes. "
            "If you did not try to sign in, ignore this email.")
    html = (f"<p>Your AI Voice verification code is:</p>"
            f"<p style='font-size:32px;font-weight:bold;letter-spacing:6px'>{code}</p>"
            f"<p>It expires in {OTP_TTL_SECONDS // 60} minutes. "
            "If you did not try to sign in, ignore this email.</p>")
    async with ClientSession(timeout=None) as session:
        if BREVO_API_KEY:
            async with session.post(
                "https://api.brevo.com/v3/smtp/email",
                headers={"api-key": BREVO_API_KEY, "Content-Type": "application/json", "Accept": "application/json"},
                json={"sender": {"name": OTP_FROM_NAME, "email": OTP_FROM_EMAIL},
                      "to": [{"email": email}], "subject": subject,
                      "textContent": text, "htmlContent": html},
            ) as r:
                if r.status not in (200, 201):
                    raise RuntimeError(f"Brevo HTTP {r.status}: {(await r.text())[:300]}")
            return
        async with session.post(
            "https://api.resend.com/emails",
            headers={"Authorization": f"Bearer {RESEND_API_KEY}", "Content-Type": "application/json"},
            json={"from": f"{OTP_FROM_NAME} <{OTP_FROM_EMAIL}>", "to": [email],
                  "subject": subject, "text": text, "html": html},
        ) as r:
            if r.status not in (200, 201):
                raise RuntimeError(f"Resend HTTP {r.status}: {(await r.text())[:300]}")

def _rate_limited(key: str, limit: int, window: int) -> bool:
    now = time.time()
    hits = [t for t in otp_send_log[key] if now - t < window]
    otp_send_log[key] = hits
    if len(hits) >= limit:
        return True
    hits.append(now)
    return False

async def handle_otp_send(request: web.Request) -> web.Response:
    try:
        data = await request.json()
    except Exception:
        return web.json_response({"error": "JSON body required"}, status=400)
    email = str(data.get("email") or "").strip().lower()
    if not EMAIL_RE.match(email):
        return web.json_response({"error": "Please enter a valid email address."}, status=400)
    if not _otp_configured():
        return web.json_response(
            {"error": "Email code sending is not set up yet. Please try again later."},
            status=503)
    now = time.time()
    prev = otp_store.get(email)
    if prev and now - prev["last_sent"] < OTP_RESEND_COOLDOWN:
        wait = int(OTP_RESEND_COOLDOWN - (now - prev["last_sent"])) + 1
        return web.json_response(
            {"error": f"Please wait {wait} seconds before asking for a new code.", "retryAfter": wait},
            status=429)
    ip = request.headers.get("X-Forwarded-For", request.remote or "?").split(",")[0].strip()
    if _rate_limited("email:" + email, 5, 3600) or _rate_limited("ip:" + ip, 20, 3600):
        return web.json_response(
            {"error": "Too many codes requested. Please try again after some time."}, status=429)
    code = f"{secrets.randbelow(900000) + 100000:06d}"
    try:
        await _send_otp_email(email, code)
    except Exception as e:  # noqa: BLE001
        return web.json_response(
            {"error": "Could not send the code to your email. Please check the email and try again.",
             "detail": str(e)[:200]}, status=502)
    otp_store[email] = {"hash": _otp_hash(email, code), "expires": now + OTP_TTL_SECONDS,
                        "attempts": 0, "last_sent": now}
    # Code is only in the email - never in this response.
    return web.json_response({"ok": True, "expiresIn": OTP_TTL_SECONDS,
                              "resendAfter": OTP_RESEND_COOLDOWN})

async def handle_otp_verify(request: web.Request) -> web.Response:
    try:
        data = await request.json()
    except Exception:
        return web.json_response({"error": "JSON body required"}, status=400)
    email = str(data.get("email") or "").strip().lower()
    code = re.sub(r"\D", "", str(data.get("code") or ""))
    if not EMAIL_RE.match(email) or len(code) != 6:
        return web.json_response({"error": "Please enter all 6 digits of the code."}, status=400)
    rec = otp_store.get(email)
    if not rec:
        return web.json_response(
            {"error": "This code is no longer valid. Tap Resend code for a new one."}, status=400)
    if time.time() > rec["expires"]:
        otp_store.pop(email, None)
        return web.json_response(
            {"error": "This code has expired. Tap Resend code for a new one."}, status=400)
    if not hmac.compare_digest(rec["hash"], _otp_hash(email, code)):
        rec["attempts"] += 1
        left = OTP_MAX_ATTEMPTS - rec["attempts"]
        if left <= 0:
            otp_store.pop(email, None)
            return web.json_response(
                {"error": "Too many wrong tries. Tap Resend code for a new code.", "triesLeft": 0},
                status=400)
        return web.json_response(
            {"error": f"Wrong code \u2014 {left} {'try' if left == 1 else 'tries'} left.",
             "triesLeft": left}, status=400)
    otp_store.pop(email, None)
    return web.json_response(
        {"ok": True, "email": email, "token": _make_session_token(email)})

async def handle_auth_config(request: web.Request) -> web.Response:
    """Public login config for the page (client ID is not a secret)."""
    return web.json_response({
        "googleConfigured": _google_configured(),
        "googleClientId": GOOGLE_CLIENT_ID,
        "otpEmailConfigured": _otp_configured(),
    })

async def handle_google_auth(request: web.Request) -> web.Response:
    try:
        data = await request.json()
    except Exception:
        return web.json_response({"error": "JSON body required"}, status=400)
    if not _google_configured():
        return web.json_response(
            {"error": "Google sign-in is not set up yet. Please use email login."},
            status=503)
    credential = str(data.get("credential") or "").strip()
    if not credential or len(credential) > 8192:
        return web.json_response(
            {"error": "Google sign-in did not finish. Please try again."}, status=400)
    ip = request.headers.get("X-Forwarded-For", request.remote or "?").split(",")[0].strip()
    if _rate_limited("google-ip:" + ip, 30, 3600):
        return web.json_response(
            {"error": "Too many sign-in tries. Please try again after some time."},
            status=429)
    try:
        # verify_oauth2_token does a network fetch of Google's keys; keep it
        # off the event loop.
        user = await asyncio.to_thread(_verify_google_id_token, credential)
    except Exception:  # noqa: BLE001 - do not leak token details to the browser
        return web.json_response(
            {"error": "Google sign-in could not be verified. Please try again."},
            status=401)
    return web.json_response({
        "ok": True,
        "provider": "google",
        "sub": user["sub"],
        "email": user["email"],
        "name": user["name"],
        "picture": user["picture"],
        "token": _make_session_token(user["email"]),
    })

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
    voice_id = VOICES[voice_name]
    try:
        if AZURE_KEY and AZURE_REGION:
            audio = await synth_azure(text, voice_id, rate, pitch)
            mode = "azure-official"
        else:
            audio = await synth_edge_test(text, voice_id, rate, pitch)
            mode = "edge-test-unofficial"
    except Exception as e:  # noqa: BLE001
        return web.json_response({"error": str(e)}, status=502)
    return web.Response(
        body=audio,
        content_type="audio/mpeg",
        headers={"X-Voice-Mode": mode, "Cache-Control": "no-store"},
    )


async def handle_health(request: web.Request) -> web.Response:
    return web.json_response(
        {
            "ok": True,
            "mode": "azure-official" if (AZURE_KEY and AZURE_REGION) else "edge-test-unofficial",
            "voices": list(VOICES.keys()),
            "otpEmailConfigured": _otp_configured(),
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
    # TODO (selling): find user by account_email, set plan=record["plan"]
    # ('starter' = 50,000 chars / 'unlimited') in DB.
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
verification code and to identify your account.</li>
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


def main() -> None:
    app = web.Application()
    app.router.add_get("/", handle_index)
    app.router.add_get("/privacy", handle_privacy)
    app.router.add_get("/terms", handle_terms)
    app.router.add_get("/robots.txt", handle_robots)
    app.router.add_get("/sitemap.xml", handle_sitemap)
    app.router.add_get("/api/health", handle_health)
    app.router.add_post("/api/tts", handle_tts)
    app.router.add_get("/api/auth/config", handle_auth_config)
    app.router.add_post("/api/auth/google", handle_google_auth)
    app.router.add_post("/api/auth/otp/send", handle_otp_send)
    app.router.add_post("/api/auth/otp/verify", handle_otp_verify)
    app.router.add_post("/api/payment/webhook", handle_razorpay_webhook)
    app.router.add_post("/api/payment/paypal/ipn", handle_paypal_ipn)
    web.run_app(app, host="0.0.0.0", port=PORT)


if __name__ == "__main__":
    main()
