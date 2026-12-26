# XHackGuard 1.0.0

A Windows desktop application that reads the source of an app or website **you
built or are authorised to test** and reports bugs, errors and security
weaknesses in it - with the root cause, the impact and the fix for each one.

Every feature is a plugin, so new checks can be added later without touching the
application core.

---

## Quick start

1. Install **Python 3.9 or newer** from
   <https://www.python.org/downloads/windows/> and tick *"Add python.exe to
   PATH"* during setup.
2. Double-click **`XHackGuard.bat`**.
3. Press **Folder…**, pick the source folder of your application.
4. Press **Run Scan**.
5. Double-click any row in the Findings tab to read the detail, the evidence
   from your own code, and the recommended fix.
6. Press **Export Report** to save it as HTML, Markdown, JSON or SARIF.

There is nothing to install and no dependencies: the app uses only the Python
standard library (`tkinter` ships with Python on Windows).

### Command line

```cmd
python main.py                              # launch the GUI
python main.py --scan C:\projects\mysite    # headless scan
python main.py --scan . --html report.html
python main.py --hostscan TARGET --hostscan-out host_out/scan1
python main.py --hostscan TARGET --hostscan-cve --hostscan-cve-cache cve_cache
python main.py --hostscan-diff host_out/old/host-report.json host_out/new/host-report.json --hostscan-out host_out/diff
python main.py --hostscan-diff host_out/old/host-report.json host_out/new/host-report.json --hostscan-zip diff.zip
python main.py --poc http://127.0.0.1:8000/ --poc-dry-run   # list planned requests, send nothing
python main.py --poc http://127.0.0.1:8000/ --poc-confirm-owned --scope scope.txt --max-requests 200   # active PoC
python main.py --list-plugins
python main.py --self-test
```

`XHackGuard-CLI.bat` opens a console and passes arguments through, so you can
drop it into a CI job:

```cmd
XHackGuard-CLI.bat --scan %CD% --sarif xhackguard.sarif --min-severity medium
```

---

## What it detects

| Module | What it looks for |
|---|---|
| **Hardcoded Secrets & Credentials** | AWS / Google / Stripe / Slack / GitHub / GitLab / SendGrid / Twilio / Shopify / Discord keys, private key blocks, credentials inside connection strings, and generic `password = "…"` assignments filtered by keyword + Shannon entropy |
| **High-Entropy String Detector** | unlabelled keys and tokens that carry no recognisable keyword |
| **Injection & Dangerous Data Flows** | SQL injection (PHP, Node, Python, Java, .NET, Go), OS command injection, SSTI, unsafe deserialisation (`pickle`, `yaml.load`, `unserialize`, `readObject`, `eval`), path traversal, SSRF, open redirect, unrestricted upload |
| **Broken Access Control & Auth** | JWT pitfalls (`none` alg, unverified decode, hardcoded secret), client-controlled roles, mass assignment, missing authorisation, IDOR shapes, session fixation, predictable session ids, missing CSRF, login hardening |
| **Cross-Site Scripting (XSS)** | reflected XSS per stack, DOM sinks (`innerHTML`, `document.write`, `insertAdjacentHTML`, jQuery), raw-HTML framework props (`dangerouslySetInnerHTML`, `v-html`, `[innerHTML]`), template autoescape bypasses, unchecked `postMessage` |
| **Configuration & Hardening** | debug mode in production, CORS misconfiguration, TLS verification disabled, weak crypto (MD5/SHA1 passwords, DES/RC4, ECB, hardcoded IV, `Math.random` tokens), missing security headers, world-writable files, secrets in logs, committed `.env` / `.git` / `phpinfo` / keys |
| **Dependency & Supply Chain** | known-vulnerable pinned versions (offline advisory table), floating version pins, missing lockfiles, npm install-time scripts, dependencies over plain HTTP |

Languages understood: PHP, JavaScript, TypeScript, Python, Java, Kotlin, C#,
Go, Ruby, Rust, Swift, plus HTML/templates, SQL, shell, Docker, Terraform and
all common config formats.

---
## Active PoC mode (1.1.0)

Static findings are leads. The PoC mode sends safe, rate-limited requests to a
running instance you own and turns a lead into evidence, with a reproducible
artifact for each one.

## The interface

| Tab | What it is for |
|---|---|
| **Scan** | Target path, include/exclude globs, severity floor, per-module checkboxes, Run/Cancel |
| **Findings** | Sortable, filterable list. Every row carries severity, title, `file:line`, category, CWE and confidence. Double-click for the full write-up |
| **PoC** | Active verification against a running URL you own, with requests and artifacts. The `Dry run` checkbox lists planned requests and sends nothing (CLI: `--poc-dry-run`). Active runs need an ownership confirmation (`--poc-confirm-owned` or the GUI checkbox), a scope allowlist (`--scope FILE` or `Scope file`), and a request limit (default 200, max 500). A dry-run plan summary is printed or shown in a confirmation dialog before the first request. Bootstrap and auto-login traffic use the same scope check, request limit and plan summary; browser bootstrap subresources also count toward the request limit, later subresources stop when it is reached, and a failed route filter falls back to one counted navigation or skips the page when the budget is empty. GUI `Replay`, GUI `Tindak lanjut sqlmap`, and active `--poc-follow` use the same guard: scope check, request limit and plan summary before sending (`--poc-follow list` stays read-only) |
| **Host Scan** | External, read-only TCP connect scan and protocol banners. Optional CVE matching (NVD, CISA KEV, EPSS, vendor advisories) uses a local cache. Passive HTTP/HTTPS `GET /` checks report the page title, HTTPS redirect, security headers, cookie attributes, and version fingerprints. TLS certificates are also inspected over SMTP, POP3, and IMAP STARTTLS and PostgreSQL SSLRequest. Sub-tabs show **Open Ports**, **Jalur Masuk** cards (CVE and exposure for RDP, SMB, FTP, Telnet, HTTP/HTTPS, databases and more), **Accepted** findings from a baseline report or exception file, and the run log. Writes `host-report.json`, `host-report.md`, standalone `host-report.html`, `host-inventory.csv`, and the `host-report.zip` bundle (JSON, Markdown, HTML, CSV, SARIF) to the chosen output folder or `host_out/` |
| **Host Diff** | Compare two existing `host-report.json` files without network access. Shows added, removed and changed ports, services, CVE, KEV and EPSS; optionally writes `host-diff.json`, `host-diff.md`, standalone `host-diff.html`, and `host-diff.zip`. `--hostscan-html FILE` and `--hostscan-zip FILE` work for scans and diffs |
| **Modules** | Every discovered plugin, its version, category and load status. This is where you confirm a new feature is installed |
| **Log** | Raw engine log: files collected, per-plugin timing, errors |
| **About** | What the tool does and where the plugin folder lives |

The findings table colour-codes severity and the status bar keeps a running
count of critical / high / medium / low / info.

A short manual test list for the Host Scan and Host Diff tabs (on a machine
with tkinter) is in `docs/CHECKLIST-HOSTSCAN-GUI.md`.

---

## Reports

| Format | Use it for |
|---|---|
| **HTML** | One self-contained file. Opens in any browser, works offline, respects dark mode. Send this to a client or attach it to a ticket |
| **Markdown** | Paste into a pull request, a GitHub issue or your docs |
| **JSON** | Machine readable - feed your own dashboard, or diff two scans to prove a fix |
| **SARIF 2.1.0** | GitHub code scanning, Azure DevOps, and most CI security tabs. Use `--min-severity high` to gate a pipeline |

Every finding in every format carries: severity, title, location, category, CWE,
OWASP, confidence, the code evidence, the impact, the remediation and the
detecting plugin.

---

## Adding features later

This is the design goal, so it is deliberately cheap.

```
plugins/
└── my_new_check/
    ├── __init__.py      # def get_plugins(): return [MyCheck()]
    └── my_new_check.py  # class MyCheck(Plugin): ...
```

Drop the folder in, press **Reload Plugins**, and the check appears with its own
toggle and its own findings in the report. The full API - metadata, the scan
context, the finding model, precision and performance rules, testing - is in
**[docs/PLUGIN_GUIDE.md](PLUGIN_GUIDE.md)**. A working template is already in
`plugins/example_plugin/`.

---

## Tests

```cmd
python main.py --self-test                    REM detection smoke test
python tests\test_end_to_end.py               REM scan + all four exporters
python tests\test_detection_quality.py        REM what it must AND must not report
python tests\test_performance.py              REM speed on a large real tree
python tests\smoke_gui.py                     REM builds and drives the window
```

`test_detection_quality.py` is the important one: it checks that a correctly
written app produces **zero** critical/high findings, because a scanner that
cries wolf is worse than no scanner.

`tools\profile_scan.py` profiles a scan and shows the hottest functions, which
is the first thing to run if a plugin feels slow.

---

## How to read the results

* **Critical / high** - a real defect class with a clear path to exploitation.
  Fix before release.
* **Medium** - a weakness that needs another bug or a specific condition to
  matter, or a missing defence layer.
* **Low / info** - hardening. Fix opportunistically.

Every finding is a **lead from reading code**, not a proven exploit. The tool
never sends a request to a running server and never modifies your files. Confirm
each one by hand - the finding text tells you exactly what to check and how to
verify it.

---

## Notes and limits

* Static analysis only. It cannot see runtime configuration, network topology,
  or bugs created by data you do not have in the source tree.
* The dependency advisory table is a curated offline list. For full CVE coverage
  also run `pip-audit`, `npm audit` or `osv-scanner`.
* Binary files, minified bundles and vendored dependencies (`node_modules`,
  `vendor`, `dist`, `.git`) are skipped by design.
* Scans are read-only. Nothing is ever written into the folder you scan.

---

## Scope

Only scan code you own or are explicitly authorised to assess. XHackGuard makes
no network requests and does not attack anything; it reads files.
