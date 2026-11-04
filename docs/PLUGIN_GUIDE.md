# XHackGuard - Plugin Guide

Every detection feature in XHackGuard is a **plugin**. The application core knows
nothing about SQL injection, secrets or any other check - it only knows how to
find plugins, run them, and display what they report.

That means adding or updating a feature is a self-contained job:

1. Create a folder under `plugins/`.
2. Write a class that inherits `Plugin`.
3. Restart the app, or press **Reload Plugins**.

No core file changes. No reinstall. No rebuild.

---

## 1. The minimum viable plugin

```
plugins/
└── my_check/
    ├── __init__.py       # exposes get_plugins()
    └── my_check.py       # the implementation
```

`plugins/my_check/__init__.py`:

```python
from .my_check import MyCheck


def get_plugins():
    return [MyCheck()]
```

`plugins/my_check/my_check.py`:

```python
from core.plugin_api import Finding, Plugin, ScanContext, Severity


class MyCheck(Plugin):
    id = "mycheck.thing"
    name = "My Check"
    description = "What this check finds, in one sentence."
    version = "1.0.0"
    author = "you"
    category = "sast"
    order = 100
    accepts = ("file", "directory")

    def run(self, ctx: ScanContext):
        for sf in ctx.iter_files(extensions=[".py", ".php"]):
            ctx.check_cancel()
            for lineno, line, match in sf.find_lines(r"dangerous_call\("):
                ctx.report(Finding(
                    title="Dangerous call",
                    severity=Severity.MEDIUM,
                    category="sast",
                    file=sf.relpath,
                    line=lineno,
                    evidence=line.strip()[:300],
                    description="Why this is a problem and what causes it.",
                    impact="What an attacker gains.",
                    remediation="The specific fix.",
                    cwe="CWE-000",
                    confidence="medium",
                ))
        return ctx.summary()
```

That is a complete, working feature. It appears in the **Modules** tab, gets a
checkbox on the **Scan** tab, and its findings land in the report with the same
severity colouring and export support as the built-in checks.

---

## 2. Plugin metadata

| Attribute | Meaning |
|---|---|
| `id` | Unique, stable identifier. Namespace it: `"mycheck.thing"`. Shown in reports. |
| `name` | Human-readable title in the UI. |
| `description` | One or two sentences. Shown in the Modules tab. |
| `version` | Your plugin's version. Bump it when behaviour changes. |
| `author` | You. |
| `category` | Used for grouping and SARIF rule names. Existing: `secrets`, `injection`, `authz`, `xss`, `config`, `deps`. Add your own freely. |
| `order` | Execution order, low runs first. Default `100`. |
| `accepts` | What targets make sense: `("file", "directory")`. Informational. |
| `requires` | Python module names that must import, e.g. `("yaml",)`. Missing ones disable the plugin with a clear reason instead of crashing. |
| `enabled_by_default` | `False` keeps it in the app but off at scan time. |
| `references` | Optional list of URLs shown with each finding. |

---

## 3. The `ScanContext` - everything you are allowed to touch

| Member | Purpose |
|---|---|
| `ctx.files` | `list[SourceFile]` - every file found in the target |
| `ctx.iter_files(extensions=None, skip_binary=True)` | Generator over the files, with binary skipping |
| `ctx.files_with_ext(".py", ".php")` | Filtered list |
| `ctx.report(finding)` | Emit a finding |
| `ctx.emit(**kwargs)` | Same, with keyword arguments |
| `ctx.log(msg)` | Write a line to the Log tab |
| `ctx.check_cancel()` | Raise if the user pressed Cancel - call it in every loop |
| `ctx.cancelled()` | Non-raising check |
| `ctx.snippet(sf, line, span=2)` | Formatted code window for evidence |
| `ctx.summary()` | Return value for `run()` |
| `ctx.target` | The path the user selected |
| `ctx.root` | `Path` of the scan root |
| `ctx.read(relpath)` | Read a file inside the root (path-escape safe) |
| `ctx.exists(relpath)` | Does a path exist relative to the root |
| `ctx.config` | Dict of user settings (currently empty, reserved) |
| `ctx.timeout` | Seconds before the engine abandons the plugin |

### `SourceFile`

| Member | Purpose |
|---|---|
| `sf.path` | Absolute `Path` |
| `sf.relpath` | Path relative to the scan root - **use this in findings** |
| `sf.ext` | Lowercase suffix, cached |
| `sf.language` | Detected language, cached |
| `sf.size` | Bytes |
| `sf.read_text()` | Full text, cached after first read |
| `sf.lines()` | `splitlines()`, cached |
| `sf.line_of(offset)` | 1-based line number for a character offset (binary search) |
| `sf.finditer(pattern)` | Regex matches over the whole file |
| `sf.find_lines(pattern)` | `(lineno, line, match)` per line |
| `sf.is_binary()` | Cached binary heuristic |

Reads are cached per file, so calling `sf.lines()` from five plugins costs one
decoding, not five. Use `sf.line_of()` rather than `text.count("\n", 0, pos)` -
the latter is O(n) per call and turns a scan quadratic.

---

## 4. Writing a `Finding`

```python
Finding(
    title       = "SQL injection - query built from request data",
    severity    = Severity.CRITICAL,
    category    = "injection",
    file        = sf.relpath,
    line        = lineno,
    column      = 1,
    evidence    = ctx.snippet(sf, lineno),
    description = "Root cause: what is wrong and why it exists.",
    impact      = "What an attacker gains, spelled out.",
    remediation = "The exact fix, not a platitude.",
    cwe         = "CWE-89",
    owasp       = "A03:2021",
    confidence  = "high",          # high | medium | low
    tags        = ["sqli", "taint"],
    references  = ["https://owasp.org/..."],
    extra       = {"sink": line},
)
```

Rules that keep the report trustworthy:

* **Always fill `description`, `impact` and `remediation`.** A finding without a
  fix trains the user to ignore the tool.
* **Set `confidence` honestly.** `high` = you have seen this exact pattern be
  exploitable. `medium` = it needs a human to confirm. `low` = triage lead.
* **Use `sf.relpath` in `file`**, never an absolute path - the report must be
  portable between machines and CI.
* **Point at the line that is wrong**, not the start of the function.

---

## 5. Precision discipline

This is the part that decides whether the tool is useful.

* **Check both sides of the operator.** Before adding a rule, write down a safe
  version of the same code and confirm your rule stays silent on it. The test
  suite has `tests/fixtures/clean_app/` for exactly this.
* **Prefer taint over shape.** "A query is built with string concatenation" is
  weak. "A query is built with string concatenation **and** a request source is
  in the same window" is strong. That is what `plugins/injection` does with its
  `need_source` flag.
* **Suppress on evidence of a fix.** If the line already calls
  `htmlspecialchars` / `prepare` / `escapeshellarg`, stay silent. Most of the
  built-in rules carry a `negative` regex for this.
* **Cap your output.** A rule that fires 800 times on one codebase is a rule
  nobody reads. `max_hits` / `per_file` caps exist for this reason.
* **Report shape problems at `low`/`medium`, real defects at `high`/`critical`.**
  If a check can only say "this looks like it might be IDOR", it is a lead, not
  a critical.

### Performance rules

* Resolve per-file predicates (`scope`, extension, language) **once per file**,
  outside the line loop.
* Use a cheap literal `in text` pre-filter before running an expensive regex.
* Compile regexes once in `setup()`, not per line.
* Guard long loops with `ctx.check_cancel()`.
* Assume a `2000`-line generated file and a minified bundle both exist.

Budget: a plugin should stay under roughly 10 seconds on 1000 files. If it does
not, profile it - see `tools/profile_scan.py`.

---

## 6. Optional lifecycle hooks

```python
class MyCheck(Plugin):
    def available(self):
        # return (False, "reason") to grey the plugin out instead of failing
        return True, ""

    def setup(self, ctx):
        # once before run(): compile rules, load a wordlist
        self.rules = [re.compile(p) for p in PATTERNS]

    def run(self, ctx):
        ...

    def teardown(self, ctx):
        # once after run(), always called even on error
        ...
```

Raising in `setup()` skips the plugin and puts the error in the Modules tab.
Raising anywhere else is captured per plugin - the remaining plugins still run,
and the traceback goes to the Log tab and the report's "Plugin errors" section.

---

## 7. Testing your plugin

```cmd
python main.py --list-plugins
```

confirms it loaded, its version, and whether it is available.

```cmd
python main.py --scan path\to\your\code --show 50 --show-evidence
```

runs it headless. Point it at a folder you know is clean and confirm it stays
quiet, then at something deliberately vulnerable (`tests\fixtures\vulnerable_app`)
and confirm it fires.

Add a case to `tests/test_detection_quality.py` for both directions.

---

## 8. Shipping an update

A plugin update is just a folder replacement:

1. Bump `version` in the plugin.
2. Replace the folder in `plugins/`.
3. **Reload Plugins** in the app.

For distribution to other machines, ship the folder as a zip and drop it in
`plugins/`. Extra plugin locations can be added to `settings.json`
(`"plugin_dirs": ["D:\\shared\\xhackguard-plugins"]`) for a team-wide library.

---

## 9. Sharing code between plugins

Put shared helpers in a package outside `plugins/`, e.g. `core/helpers/`, and
import normally. Do **not** import one plugin from another - plugin discovery
re-imports packages on reload, and cross-imports make that fragile.
