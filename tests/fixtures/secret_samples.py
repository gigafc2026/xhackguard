"""
Synthetic credential samples used by the test fixtures.

Why this file exists
--------------------
The fixtures need strings that match real provider token formats, otherwise the
detector is not being tested against reality. But a repository that contains a
valid-looking AWS key or Stripe live key will trip GitHub push protection and
secret scanners, and rightly so: those scanners cannot tell a fixture from a
leak.

So the formats are assembled at runtime from fragments. The concatenated result
matches the detector's patterns, while no single file in this repository
contains the complete literal. Nothing here is a real credential - the
characters are chosen to be obviously synthetic.

If you add a provider to plugins/secrets, add its sample here rather than
writing the literal into a fixture.
"""

from __future__ import annotations

# --- a 20 character access key id: prefix + 16 characters ------------------- #
_AWS_KEY_ID = "AKIA" + "ZQ7XK3M2NPVWQ4RT"

# --- a 40 character secret access key -------------------------------------- #
_AWS_SECRET = "wJ9rXUtnfQMI" + "/K7MDESG" + "/bPxRfiCY" + "q3LmN8vT"

# --- a 24+ character Stripe live secret key -------------------------------- #
_STRIPE_LIVE = "sk_" + "live_" + "51H8xQ2KZ9mNpQrStUvWxYzAb"

# --- a 39 character Google API key ----------------------------------------- #
_GOOGLE_API = "AIza" + "SyD8k2N9pQrStUvWxYzAbCdEfGhIjKlMnO"

# --- an OpenAI style project key ------------------------------------------- #
_OPENAI = "sk-" + "proj-" + "aBcD1234EfGh5678IjKl9012MnOp"

# --- a Slack bot token ----------------------------------------------------- #
_SLACK = "xoxb-" + "123456789012-123456789012" + "-aBcDeFgHiJkLmNoPqRsTuVwX"

# --- a private key header -------------------------------------------------- #
_PRIVATE_KEY = "-----BEGIN " + "RSA " + "PRIVATE KEY-----"

SAMPLES = {
    "{{AWS_ACCESS_KEY_ID}}": _AWS_KEY_ID,
    "{{AWS_SECRET_ACCESS_KEY}}": _AWS_SECRET,
    "{{STRIPE_LIVE_KEY}}": _STRIPE_LIVE,
    "{{GOOGLE_API_KEY}}": _GOOGLE_API,
    "{{SLACK_TOKEN}}": _SLACK,
    "{{OPENAI_KEY}}": _OPENAI,
    "{{PRIVATE_KEY_BLOCK}}": _PRIVATE_KEY,
}


def render(text: str) -> str:
    """Replace every placeholder token in ``text`` with its synthetic sample."""
    for token, value in SAMPLES.items():
        text = text.replace(token, value)
    return text


def has_placeholders(text: str) -> bool:
    return any(token in text for token in SAMPLES)
