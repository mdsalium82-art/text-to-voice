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
import time
from collections import defaultdict

from aiohttp import ClientSession, web

PORT = int(os.environ.get("PORT", "8000"))
AZURE_KEY = os.environ.get("AZURE_SPEECH_KEY", "").strip()
AZURE_REGION = os.environ.get("AZURE_SPEECH_REGION", "").strip()
RAZORPAY_WEBHOOK_SECRET = os.environ.get("RAZORPAY_WEBHOOK_SECRET", "").strip()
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
    # find user by notes.user_id, set plan='unlimited', plan_until=+30 days in DB.
    return web.json_response({"ok": True})


async def handle_index(request: web.Request) -> web.FileResponse:
    return web.FileResponse(os.path.join(os.path.dirname(__file__), "public", "index.html"))


def main() -> None:
    app = web.Application()
    app.router.add_get("/", handle_index)
    app.router.add_get("/api/health", handle_health)
    app.router.add_post("/api/tts", handle_tts)
    app.router.add_post("/api/payment/webhook", handle_razorpay_webhook)
    web.run_app(app, host="0.0.0.0", port=PORT)


if __name__ == "__main__":
    main()
