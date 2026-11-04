"""
XHackGuard - plugin template
============================

Copy this folder, rename it, and you have a new feature. Nothing else in the
application needs to change: the registry finds any package under ``plugins/``
that exposes ``get_plugins()`` (or any Plugin subclass) and lists it in the UI.

1. copy  plugins\\example_plugin  ->  plugins\\my_check
2. rename the folder and the module file
3. change the metadata (id, name, version, category, description)
4. write your checks in run()
5. restart the app, or press "Reload Plugins"

Rules of the road
-----------------
* Give every plugin a unique ``id`` (namespace it: "mycheck.thing").
* Never raise for a single bad file - catch OSError and continue.
* Call ``ctx.check_cancel()`` inside loops so the Cancel button works.
* Report through ``ctx.report(Finding(...))``, not by returning a list.
* Fill in description/impact/remediation. A finding without a fix is noise.
"""

from __future__ import annotations

import re

from core.plugin_api import Finding, Plugin, ScanContext, Severity


class TodoCommentScanner(Plugin):
    """Reports TODO / FIXME / HACK markers - a deliberately simple example."""

    id = "example.todo"
    name = "Example: TODO / FIXME markers"
    description = ("Demo plugin. Finds TODO, FIXME, HACK and XXX comments so you "
                   "can see the structure of a plugin: metadata, run(), and "
                   "ctx.report().")
    version = "1.0.0"
    author = "XHackGuard"
    category = "example"
    order = 900                   # runs last
    accepts = ("file", "directory")
    enabled_by_default = False    # off by default so it never adds noise

    MARKERS = re.compile(r"\b(TODO|FIXME|HACK|XXX)\b[:\s]*(.{0,120})", re.IGNORECASE)

    def run(self, ctx: ScanContext):
        count = 0
        for sf in ctx.iter_files():
            ctx.check_cancel()
            if sf.ext not in (".py", ".js", ".ts", ".php", ".java", ".go", ".rb",
                              ".cs", ".c", ".cpp", ".html", ".vue"):
                continue
            try:
                lines = sf.lines()
            except OSError:
                continue
            for idx, raw in enumerate(lines, start=1):
                m = self.MARKERS.search(raw)
                if not m:
                    continue
                marker = m.group(1).upper()
                note = m.group(2).strip()
                ctx.report(Finding(
                    title=f"{marker} marker left in code",
                    severity=Severity.INFO,
                    category="code-quality",
                    file=sf.relpath,
                    line=idx,
                    evidence=raw.strip()[:300],
                    description=(
                        f"A {marker} marker is present. These usually mark an "
                        "unfinished security decision: a missing validation, a "
                        "bypassed check, or a temporary workaround."
                    ),
                    impact=(
                        "No direct impact. It is a review target: confirm the "
                        "workaround did not ship to production, because TODO "
                        "markers cluster around authentication and input handling."
                    ),
                    remediation=(
                        "Resolve the item or move it into your issue tracker with "
                        "an owner and a due date, then delete the marker."
                    ),
                    cwe="",
                    confidence="high",
                    tags=["todo", "review"],
                    extra={"note": note},
                ))
                count += 1
                if count >= 100:
                    ctx.log("example.todo: cap reached")
                    return ctx.summary()
        ctx.log(f"example.todo: {count} marker(s)")
        return ctx.summary()


# --------------------------------------------------------------------------- #
# The registry calls this. Returning a list means one package can ship several
# independent checks, each with its own id and toggle in the UI.
# --------------------------------------------------------------------------- #
def get_plugins():
    return [TodoCommentScanner()]
