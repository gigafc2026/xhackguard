<div style="font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12.5px;line-height:1.5">
<textarea id="c2" readonly spellcheck="false" style="width:100%;height:420px;box-sizing:border-box;background:#0f1115;color:#e6e6e6;border:1px solid #2a2f3a;border-radius:8px;padding:12px;resize:vertical;white-space:pre;overflow:auto">"""Version to CVE lookup for WordPress, from a committed table.

No network call: data/wp_versions.json ships with the repo, and its update date
is printed in every finding so the staleness is visible rather than implied.

The claim never exceeds LIKELY. A banner is not a patch level - security plugins
mask it, distros backport silently, and a readme can be older than the install.
An entry matches when the reported version sits at or above ``introduced`` and
below ``fixed_in``.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from core.poc_api import PocContext, PocPlugin, Status
from core.plugin_api import Severity
from poc import wp_common

TABLE = Path(__file__).resolve().parents[2] / "data" / "wp_versions.json"
PARTS = re.compile(r"\d+")
LAST_ERROR = ""


def _version(text: str):
    """Three-part version tuple, or None when the banner is unusable."""
    if not text:
        return None
    found = PARTS.findall(text)
    if not found:
        return None
    numbers = [int(part) for part in found[:3]]
    while len(numbers) < 3:
        numbers.append(0)
    return tuple(numbers)


def _candidates() -> list:
    """Places the table may live, most likely first, without duplicates."""
    seen = []
    for path in (
        TABLE,
        Path(__file__).resolve().parents[1] / "data" / "wp_versions.json",
        Path.cwd() / "data" / "wp_versions.json",
    ):
        if path not in seen:
            seen.append(path)
    return seen


def _load(path=None) -> dict:
    """Parsed table, or {} when nothing readable is found. Never raises.

    The reason for a miss is kept in ``LAST_ERROR`` so the caller can print it
    instead of guessing why the lookup went quiet.
    """
    global LAST_ERROR
    for candidate in ([Path(path)] if path else _candidates()):
        try:
            text = candidate.read_text(encoding="utf-8")
        except OSError as exc:
            LAST_ERROR = f"{candidate}: {exc.__class__.__name__}"
            continue
        if not text.strip():
            LAST_ERROR = f"{candidate}: file is empty"
            continue
        try:
            data = json.loads(text)
        except ValueError as exc:
            LAST_ERROR = f"{candidate}: {exc}"
            continue
        if not isinstance(data, dict) or not data.get("entries"):
            LAST_ERROR = f"{candidate}: no entries"
            continue
        LAST_ERROR = ""
        return data
    return {}


class WpCve(PocPlugin):
    id = "poc.wp_cve"
    name = "WordPress version to CVE"
    description = "Matches the banner version against a committed CVE table."
    version = "1.0.0"
    order = 54
    needs = ()

    def run(self, ctx: PocContext) -> None:
        if not wp_common.wanted(ctx):
            return

        raw = (ctx.config.get("_cms") or {}).get("version") or ""
        current = _version(raw)
        if current is None:
            ctx.log("wp_cve: no usable version in the banner")
            return

        data = _load()
        entries = data.get("entries") or []
        if not entries:
            ctx.log(f"wp_cve: table missing or empty ({LAST_ERROR})")
            return

        hits = []
        for entry in entries:
            low = _version(entry.get("introduced", ""))
            high = _version(entry.get("fixed_in", ""))
            if low is None or high is None:
                continue
            if low <= current < high:
                hits.append(entry)
        if not hits:
            return

        updated = data.get("updated", "unknown")
        listed = "; ".join(f"{h.get('id')} ({h.get('note', '')})" for h in hits)
        ctx.emit(
            title=f"WordPress {raw} has {len(hits)} known issue(s) in the table",
            severity=Severity.MEDIUM, status=Status.LIKELY, confidence="medium",
            category="poc.wp_cve", url=ctx.target, method="GET",
            evidence=f"banner version: {raw}\ntable updated: {updated}\n"
                     f"entries: {listed}",
            description=f"The exposed banner claims {raw}, which falls inside "
                        f"{len(hits)} table entr(y/ies): {listed}. The table is a "
                        f"hand-maintained sample dated {updated}; it is not an "
                        "advisory feed and the version is not a verified patch "
                        "level.",
            impact="An unpatched core lets a public exploit land without any "
                   "plugin being involved. Confirm the exact build before filing.",
            remediation="Update core to the newest release, then re-check with "
                        "--poc-only poc.wp_cve to confirm the banner moved.",
            cwe="CWE-1104", owasp="A06:2021",
            tags=["wordpress", "cve", "outdated"],
            extra={"cms_version": raw, "table_updated": updated})
</textarea>
<div style="margin-top:6px;color:#8b93a1">poc/plugins/wp_cve.py</div>
<div style="display:flex;gap:8px;align-items:center;margin-top:8px">
<button id="b2" style="font:inherit;padding:6px 12px;border-radius:6px;border:1px solid #3a4150;background:#1a1f28;color:#e6e6e6;cursor:pointer">Copy code</button>
<button id="d2" style="font:inherit;padding:6px 12px;border-radius:6px;border:1px solid #3a4150;background:#1a1f28;color:#e6e6e6;cursor:pointer">Download</button>
<span id="s2" style="color:#7fd18b"></span>
</div>
</div>
<script>
(function(){
  var ta=document.getElementById('c2'),b=document.getElementById('b2'),d=document.getElementById('d2'),s=document.getElementById('s2');
  function say(m){s.textContent=m;setTimeout(function(){s.textContent='';},2500);}
  function fallback(){
    ta.focus();ta.select();
    var ok=false;
    try{ok=document.execCommand('copy');}catch(e){ok=false;}
    say(ok?'Copied':'Text selected - press Ctrl+C');
  }
  b.addEventListener('click',function(){
    if(navigator.clipboard&&navigator.clipboard.writeText){
      navigator.clipboard.writeText(ta.value).then(function(){say('Copied');},fallback);
    } else { fallback(); }
  });
  d.addEventListener('click',function(){
    var blob=new Blob([ta.value],{type:'text/x-python'});
    var a=document.createElement('a');
    a.href=URL.createObjectURL(blob);a.download='wp_cve.py';
    document.body.appendChild(a);a.click();a.remove();
    setTimeout(function(){URL.revokeObjectURL(a.href);},1000);
  });
})();
</script>
