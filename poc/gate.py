"""Gerbang setelah submit kredensial: tidak ada, PIN, atau captcha.

Dipakai bersama jalur HTTP dan jalur browser. Modul ini hanya menggolongkan
apa yang diminta server; tidak pernah mengirim PIN sendiri.
"""
from __future__ import annotations

import json
from dataclasses import dataclass

NONE = "none"
PIN = "pin"
CAPTCHA = "captcha"
UNKNOWN = "unknown"

SUCCESS_CODES = {"0", "true", "ok", "success"}
PIN_CODES = {"5"}
PIN_HINTS = ("pin", "otp", "verif", "kode verifikasi", "verification")
CAPTCHA_HINTS = ("captcha", "kode captcha", "security code", "are you human")

DEFAULT_PIN_LEN = 6
MIN_PIN_LEN = 4
MAX_PIN_LEN = 8


@dataclass
class Gate:
    kind: str
    detail: str = ""
    status: int = 0
    ok: bool = False
    pin_len: int = DEFAULT_PIN_LEN
    pin_field: str = ""
    captcha_fields: tuple = ()
    captcha_image: str = ""
    widget: str = ""

    @property
    def needs_input(self) -> bool:
        return self.kind in (PIN, CAPTCHA)


def _pin_len(raw) -> int:
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return DEFAULT_PIN_LEN
    return value if MIN_PIN_LEN <= value <= MAX_PIN_LEN else DEFAULT_PIN_LEN


def valid_pin(pin: str, length: int) -> bool:
    return bool(pin) and pin.isdigit() and len(pin) == length


def describe(gate: Gate) -> str:
    if gate.kind == NONE:
        return "tanpa gerbang"
    if gate.kind == PIN:
        return f"gerbang PIN {gate.pin_len} digit"
    if gate.kind == CAPTCHA:
        return "gerbang captcha " + (gate.widget or "gambar")
    return "gerbang tidak dikenal" + (f": {gate.detail}" if gate.detail else "")


def from_json(status: int, body: bytes) -> Gate:
    text = body.decode("utf-8", "replace")[:8000]
    data = None
    try:
        data = json.loads(text)
    except Exception:
        data = None

    if isinstance(data, dict):
        raw = data.get("status_code")
        code = str(raw).strip().lower() if raw is not None else ""
        message = " ".join(
            str(data.get(key) or "")
            for key in ("message", "msg", "error", "note", "info")
        ).lower()
        length = _pin_len(data.get("pin_length") or data.get("pin_len"))

        if code in PIN_CODES or any(hint in message for hint in PIN_HINTS):
            return Gate(PIN, detail=message or code, status=status, pin_len=length)
        if code in SUCCESS_CODES:
            return Gate(NONE, status=status, ok=True)
        if any(hint in message for hint in CAPTCHA_HINTS):
            return Gate(CAPTCHA, detail=message, status=status)

    low = body.lower()
    if any(hint.encode() in low for hint in CAPTCHA_HINTS):
        return Gate(CAPTCHA, status=status)
    if status in (301, 302, 303) and not data:
        return Gate(NONE, status=status, ok=True)
    return Gate(UNKNOWN, detail=f"HTTP {status}", status=status)


_JS_READ = """
() => {
  const out = {pin: '', max: 0, cap: [], img: '', widget: ''};
  if (document.querySelector('.cf-turnstile, [data-sitekey]')) out.widget = 'cf-turnstile';
  else if (document.querySelector('.g-recaptcha')) out.widget = 'g-recaptcha';
  else if (document.querySelector('.h-captcha')) out.widget = 'h-captcha';
  for (const el of document.querySelectorAll('input')) {
    const name = (el.name || el.id || '').toLowerCase();
    const type = (el.type || '').toLowerCase();
    const ph = (el.placeholder || '').toLowerCase();
    const ml = el.maxLength > 0 ? el.maxLength : 0;
    if (name.includes('pin') || name.includes('otp') || ph.includes('pin')) {
      out.pin = el.name || el.id || out.pin;
      out.max = ml;
    } else if (type === 'password' && !out.pin) {
      out.pin = el.name || el.id || out.pin;
      out.max = ml;
    }
    if (name.includes('captcha') || name.includes('kode') || ph.includes('captcha')) {
      out.cap.push(el.name || el.id || '');
    }
  }
  const img = document.querySelector('img[src*="captcha"], img[id*="captcha"]');
  if (img) out.img = img.src;
  return out;
}
"""


def from_dom(page) -> Gate:
    try:
        info = page.evaluate(_JS_READ) or {}
    except Exception:
        return Gate(UNKNOWN, detail="DOM tidak terbaca")

    if info.get("pin"):
        return Gate(PIN, pin_field=info["pin"], pin_len=_pin_len(info.get("max")))
    if info.get("widget") or info.get("cap") or info.get("img"):
        return Gate(
            CAPTCHA,
            widget=info.get("widget", ""),
            captcha_fields=tuple(info.get("cap") or ()),
            captcha_image=info.get("img", ""),
        )
    return Gate(NONE, ok=True)
