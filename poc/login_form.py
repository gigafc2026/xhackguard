"""Discover a login form and turn it into something submittable.

Heuristics stay narrow on purpose: exactly one named password field, an
in-origin action, and a user field that can be derived from the markup
right before the password box. Anything fuzzier is rejected so the caller
can fall back to a manual --login-url.

Reachability runs in three steps, each with its own ceiling: the target page,
then a couple of links whose href or text look like a way in, then a short list
of conventional paths. The guess step exists because plenty of sites keep the
login form on a path nothing links to, which used to end the search.

Two verification quirks are handled without any JavaScript:

* a CSRF token published as a meta tag is lifted into a hidden form field
  (a Laravel style csrf-token becomes _token);
* captcha fields are recognised and left empty, with the form flagged as
  needing manual input instead of pretending the submit will succeed.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urldefrag, urljoin, urlsplit

__all__ = ["LoginForm", "discover", "login_links", "parse", "plan_discovery",
           "MAX_PAGES", "MAX_GUESSES"]

MAX_PAGES = 3
MAX_GUESSES = 3
USER_WINDOW = 4

LINK_HINTS = (
    "login",
    "log-in",
    "log_in",
    "signin",
    "sign-in",
    "sign_in",
    "masuk",
    "member",
)
LINK_SKIP = (
    "logout",
    "log-out",
    "signout",
    "sign-out",
    "register",
    "daftar",
    "forgot",
    "lupa",
    "reset",
    "password",
)

GUESS_PATHS = (
    "login",
    "signin",
    "sign-in",
    "masuk",
    "admin",
    "wp-login.php",
)

USER_HINTS = ("user", "uname", "login", "email", "account", "member", "nama")
TEXT_TYPES = ("", "text", "email", "tel", "search")

CAPTCHA_HINTS = ("captcha", "kode", "code", "security", "verifikasi", "val")

CSRF_META = {
    "csrf-token": "_token",
    "csrf_token": "_token",
    "csrf": "_token",
    "_token": "_token",
    "xsrf-token": "X-XSRF-TOKEN",
    "authenticity_token": "authenticity_token",
}
CSRF_FIELD_HINTS = ("_token", "csrf", "csrftoken", "xsrf", "authenticity_token")

SKIP_TAGS = ("script", "style", "noscript", "template")


@dataclass
class _Field:
    name: str
    type: str
    placeholder: str
    value: str

    @property
    def label(self) -> str:
        return f"{self.name} {self.placeholder}".lower()

    @property
    def is_captcha(self) -> bool:
        return any(hint in self.label for hint in CAPTCHA_HINTS)


@dataclass
class _Form:
    action: str
    method: str
    fields: list[_Field] = field(default_factory=list)
    captcha_image: bool = False


@dataclass
class LoginForm:
    """A login form that survived the heuristics."""

    action: str
    method: str
    user_field: str
    pass_field: str
    hidden: dict[str, str] = field(default_factory=dict)
    literals: dict[str, str] = field(default_factory=dict)
    csrf_field: str = ""
    captcha_fields: tuple[str, ...] = ()
    captcha_image: bool = False
    source_url: str = ""

    @property
    def needs_manual(self) -> bool:
        """True when the form cannot be submitted unattended."""
        return bool(self.captcha_fields) or self.captcha_image

    def pairs(self, user: str, password: str) -> list[tuple[str, str]]:
        """Build the request body, hidden fields first."""
        data = dict(self.hidden)
        data.update(self.literals)
        data[self.user_field] = user
        data[self.pass_field] = password
        return list(data.items())

    def describe(self) -> str:
        bits = [
            f"{self.method.upper()} {self.action}",
            f"{self.user_field}/{self.pass_field}",
        ]
        if self.csrf_field:
            bits.append(f"csrf={self.csrf_field}")
        if self.captcha_fields:
            bits.append("captcha=" + ",".join(self.captcha_fields))
        elif self.captcha_image:
            bits.append("captcha=image")
        if self.needs_manual:
            bits.append("manual")
        return " ".join(bits)


class _FormParser(HTMLParser):
    """Collect forms, meta tokens, links and captcha images in one pass."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: list[_Form] = []
        self.meta: dict[str, str] = {}
        self.links: list[tuple[str, str]] = []
        self._form: _Form | None = None
        self._skip = 0
        self._anchor: str | None = None
        self._text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {key.lower(): (value or "") for key, value in attrs}

        if tag in SKIP_TAGS:
            self._skip += 1
            return

        if tag == "meta":
            name = values.get("name", "").strip().lower()
            token = values.get("content", "").strip()
            if name in CSRF_META and token:
                self.meta.setdefault(name, token)
            return

        if tag == "form":
            self._form = _Form(
                action=values.get("action", "").strip(),
                method=(values.get("method", "").strip().lower() or "get"),
            )
            self.forms.append(self._form)
            return

        if self._form is None:
            if tag == "a":
                href = values.get("href", "").strip()
                if href:
                    self._anchor = href
                    self._text = []
            return

        if tag == "input":
            self._form.fields.append(
                _Field(
                    name=values.get("name", "").strip(),
                    type=values.get("type", "").strip().lower(),
                    placeholder=values.get("placeholder", "").strip(),
                    value=values.get("value", ""),
                )
            )
            return

        if tag == "img" and "captcha" in values.get("src", "").lower():
            self._form.captcha_image = True

    def handle_endtag(self, tag: str) -> None:
        if tag in SKIP_TAGS:
            if self._skip:
                self._skip -= 1
            return

        if tag == "form":
            self._form = None
            return

        if tag == "a" and self._form is None and self._anchor is not None:
            self.links.append((self._anchor, " ".join(self._text).strip()))
            self._anchor = None
            self._text = []

    def handle_data(self, data: str) -> None:
        if self._anchor is not None and self._skip == 0 and self._form is None:
            text = data.strip()
            if text:
                self._text.append(text)


def _same_origin(url: str, base_url: str) -> bool:
    target = urlsplit(url)
    base = urlsplit(base_url)
    if target.scheme not in ("http", "https"):
        return False
    return (target.scheme, target.netloc.lower()) == (base.scheme, base.netloc.lower())


def _pick_user(fields: list[_Field], pass_index: int) -> str | None:
    """Return the field name that most likely holds the account name."""
    stop = max(-1, pass_index - 1 - USER_WINDOW)
    fallback: str | None = None
    for index in range(pass_index - 1, stop, -1):
        candidate = fields[index]
        if candidate.type not in TEXT_TYPES or not candidate.name:
            continue
        if candidate.is_captcha:
            continue
        if any(hint in candidate.label for hint in USER_HINTS):
            return candidate.name
        if fallback is None:
            fallback = candidate.name
    return fallback


def _build(form: _Form, parser: _FormParser, base_url: str) -> LoginForm | None:
    passwords = [
        index
        for index, item in enumerate(form.fields)
        if item.type == "password" and item.name
    ]
    if len(passwords) != 1:
        return None

    index = passwords[0]
    pass_name = form.fields[index].name
    action = urldefrag(urljoin(base_url, form.action or base_url))[0]
    if not _same_origin(action, base_url):
        return None

    user_name = _pick_user(form.fields, index)
    if user_name is None or user_name == pass_name:
        return None

    hidden = {
        item.name: item.value
        for item in form.fields
        if item.type == "hidden" and item.name
    }
    literals: dict[str, str] = {}
    captcha: list[str] = []
    for item in form.fields:
        if item.type not in TEXT_TYPES or not item.name:
            continue
        if item.name in (user_name, pass_name):
            continue
        if item.is_captcha:
            captcha.append(item.name)
            literals.setdefault(item.name, "")

    csrf_field = next(
        (name for name in hidden if any(hint in name.lower() for hint in CSRF_FIELD_HINTS)),
        "",
    )
    for meta_name, meta_value in parser.meta.items():
        target = csrf_field or CSRF_META[meta_name]
        hidden[target] = meta_value
        csrf_field = target
        break

    return LoginForm(
        action=action,
        method="post" if form.method == "post" else "get",
        user_field=user_name,
        pass_field=pass_name,
        hidden=hidden,
        literals=literals,
        csrf_field=csrf_field,
        captcha_fields=tuple(captcha),
        captcha_image=form.captcha_image,
        source_url=base_url,
    )


def parse(html: str, base_url: str) -> list[LoginForm]:
    """Return every login form on the page that passes the heuristics."""
    parser = _FormParser()
    try:
        parser.feed(html)
        parser.close()
    except Exception:
        pass

    found: list[LoginForm] = []
    for form in parser.forms:
        built = _build(form, parser, base_url)
        if built is not None:
            found.append(built)
    return found


def login_links(html: str, base_url: str) -> list[str]:
    """Return same-origin links that look like a way into a login page."""
    parser = _FormParser()
    try:
        parser.feed(html)
        parser.close()
    except Exception:
        pass

    targets: list[str] = []
    seen: set[str] = set()
    for href, text in parser.links:
        target = urldefrag(urljoin(base_url, href))[0]
        if target in seen or not _same_origin(target, base_url):
            continue
        blob = f"{href} {text}".lower()
        if any(skip in blob for skip in LINK_SKIP):
            continue
        if not any(hint in blob for hint in LINK_HINTS):
            continue
        seen.add(target)
        targets.append(target)
    return targets


def _fetch_text(fetch: Callable[[str], str], url: str) -> str | None:
    try:
        return fetch(url)
    except Exception:
        return None


def _guess_urls(base_url: str) -> list[str]:
    """Conventional login paths on the origin, in the order worth trying."""
    parts = urlsplit(base_url)
    origin = f"{parts.scheme}://{parts.netloc}"
    return [f"{origin}/{path}" for path in GUESS_PATHS]


def discover(fetch: Callable[[str], str], base_url: str) -> LoginForm | None:
    """Look for a login form on the page, on a few links, then on a few paths.

    At most MAX_PAGES pages are fetched for the page and the links, and at most
    MAX_GUESSES for the guessed paths, so a hostile or huge site cannot drag the
    scan on.
    """
    html = _fetch_text(fetch, base_url)
    if html is None:
        return None

    found = parse(html, base_url)
    if found:
        return found[0]

    tried = {base_url}
    pages = 1

    for url in login_links(html, base_url):
        if pages >= MAX_PAGES:
            break
        if url in tried:
            continue
        tried.add(url)
        pages += 1
        page = _fetch_text(fetch, url)
        if page is None:
            continue
        found = parse(page, url)
        if found:
            return found[0]

    guesses = 0
    for url in _guess_urls(base_url):
        if guesses >= MAX_GUESSES:
            break
        if url in tried:
            continue
        tried.add(url)
        guesses += 1
        page = _fetch_text(fetch, url)
        if page is None:
            continue
        found = parse(page, url)
        if found:
            return found[0]
    return None


def plan_discovery(base_url: str, scope=None) -> list[dict]:
    """Deterministic GET requests a dry-run auto-login discovery plans.

    The landing page comes first, then the conventional guess paths up to
    ``MAX_GUESSES``. Link pages are not listed because they depend on the live
    HTML; the run still applies the same scope check and request budget.
    """
    steps = [{"method": "GET", "url": base_url}]
    seen = {base_url}
    guesses = 0
    for url in _guess_urls(base_url):
        if guesses >= MAX_GUESSES:
            break
        if url in seen:
            continue
        seen.add(url)
        steps.append({"method": "GET", "url": url})
        guesses += 1
    if scope is not None:
        steps = [step for step in steps if scope.allows(step["url"])]
    return steps
