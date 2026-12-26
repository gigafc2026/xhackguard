# PoC mode

Static findings are leads. PoC mode turns a lead into evidence by sending
requests to a target you own.

## Safety contract

- Active runs need explicit target ownership confirmation, an explicit scope
  allowlist that contains the target, and a bounded request limit. Dry-run mode
  sends nothing and is exempt from these checks.
- Before an active run sends a request, it prints a dry-run plan summary. In the
  GUI the same summary opens in a confirmation dialog with OK / Cancel.
- GET/HEAD/OPTIONS by default; POST/PUT/DELETE only with `--state-changing`.
- The one exception is the login submit, which is a POST and runs whenever a
  login is configured, `--state-changing` or not.
- Every URL is checked against the scope before a socket is opened.
- Rate, budget and crawl depth come from a profile; explicit flags override it.
- Redirects are not followed unless asked; the crawl stays in scope.
- Every request and response is recorded and written to the artifact folder.
- Markers use the reserved domain `xhackguard.invalid`.
- The out-of-band listener binds locally and is closed when the run ends.

## Profiles

| Profile | Rate | Budget | Pages | Methods | Redirects |
|---|---|---|---|---|---|
| `safe` | 1/s | 100 | 15 | read only | no |
| `normal` | 4/s | 400 | 40 | read only | no |
| `aggressive` | 10/s | 1500 | 120 | state-changing | yes |

Default is `normal`. A flag you pass explicitly always wins, so
`--profile safe --rate 2` runs at 2/s.

## Scope

```text
# scope.txt
staging.example.com
*.example.com/api/*
!example.com/logout
re:^api\.example\.com/v[12]/
```

One rule per line. A bare line is an allow rule. A leading `!` denies, and a
line starting with `re:` is a regular expression. The file is authoritative:
once `--scope` is given, nothing outside the listed rules is requested, not
even the target host itself.

Rules match `host + path`. A rule with a path is compared against that pair, so
`!staging.example.com/logout` works while a bare `/logout` does not. Include the
port when the target runs on one.

For an active run the scope file is required, must contain at least one allow
rule, and must allow the target URL. A deny-only or empty file is refused.

## Active-mode safety guard

Every active run (`--poc` without `--poc-dry-run`) passes through the same guard
in the CLI and the GUI before the first request or scheme probe is sent:

| Check | CLI | GUI | Refused when |
|---|---|---|---|
| Ownership confirmation | `--poc-confirm-owned` | tick `I confirm I own or may test this target` | missing |
| Scope allowlist | `--scope FILE` | `Scope file` field | missing, unreadable, no allow rule, or target not allowed |
| Request limit | `--max-requests N` | `Max req` field | less than 1 or above 500; default is 200 |
| Plan summary | printed before the active run | confirmation dialog before the run | planning fails |

The CLI prints the plan summary and then `Guard ok: starting active run.` The
summary shows the target, ownership status, scope source and rule count, the
request limit, selected modules, and up to 10 planned requests from a dry-run
plan (the plan sends nothing). In the GUI, Cancel in the confirmation dialog
stops before any request and keeps the old results on screen.

A refused CLI run exits with code `2`, prints `guard error: ...` on stderr, and
sends no request. Bare hosts are checked against the scope before the scheme
resolution probe. The limit defaults to 200 even for profiles with a higher
budget, and 500 is the hard maximum. `--poc-dry-run` does not need the guard
flags.

Bootstrap and auto-login traffic use the same checks. In the GUI, the browser
warm-up counts every in-scope request, including subresources, toward the
request limit. The browser route filter checks every request: out-of-scope
URLs and subresources are blocked without spending a budget unit, while each
in-scope request spends one unit and increments `session.requests`. When the
limit is reached during browser warm-up, later subresources are aborted and
`session.limit_reached` is set with the note `request limit reached`; requests
already sent stay counted. If the browser route cannot be installed, warm-up
falls back to one navigation: it spends one unit and counts one request before
`goto`, or does not open the page when the budget is already empty. If the
browser starts with an empty budget, it does not launch at all and sets the
same limit note. Token fetch, login submit, PIN/captcha steps and redirects
pass the scope check and consume the same request budget; after bootstrap, the
remaining budget is passed to the PoC modules. In the CLI, auto-login
discovery GETs and the login submit use the engine HTTP client with the same
scope and request limit; an exhausted budget stops discovery or aborts login
with an error instead of sending more requests. The dry-run plan lists the
deterministic bootstrap and auto-login discovery requests, skips out-of-scope
steps, stops at the limit, and adds a `Login/bootstrap: <source> (<state>)`
line to the summary. Browser subresources are counted at runtime because the
plan cannot know them in advance. Steps that depend on the live page (hidden
fields, PIN, captcha, link pages) follow the same scope check and limit when
they are sent.

The guard also covers the other active senders:

- **GUI `Replay`** uses the same ownership checkbox, `Scope file` and `Max req`
  fields. The selected finding or request URL must be allowed by the scope, and
  the limit must be valid (empty means 200). A confirmation dialog titled
  `Confirm replay` shows an `Active PoC plan (replay)` summary with the target,
  method, scope, request limit and the one planned request. Cancel sends
  nothing; OK sends exactly one request with a single-request client. The
  status line shows `replay refused` or `cancelled before replay`.
- **GUI sqlmap follow-up** (`Tindak lanjut sqlmap`, `Otomatis`, picker picks
  and `Dump`) uses the same ownership checkbox, `Scope file` and `Max req`
  fields. The follow-up URL (`sqlmap_url` or the finding URL) must be allowed
  by the scope, and the limit must be valid (empty means 200). A confirmation
  dialog titled `Confirm sqlmap follow-up` shows an `Active PoC plan
  (follow-up)` summary with the target, scope, request limit, action and the
  planned step before sqlmap runs. Cancel sends nothing and sets the status to
  `cancelled before follow-up`; a refused attempt sets `follow-up refused` and
  shows an error dialog. The request limit is passed to the worker as a step
  budget, so an automatic chain stops when the limit is reached. Each picker
  step asks for confirmation again before it runs.
- **Active `--poc-follow`** (every mode except `--poc-follow list` / `ls`) needs
  `--poc-confirm-owned`, `--scope FILE` and `--max-requests N` under the same
  rules. Every follow-up URL is checked against the scope before sqlmap runs;
  one out-of-scope target refuses the whole command with exit code `2` and no
  request. sqlmap has no request cap of its own, so each follow-up step (one
  sqlmap invocation) counts as one request and the limit caps the total steps:
  `--follow-all` leaves later endpoints unrun, and `--follow-auto` stops
  mid-chain when the limit is reached. Before sqlmap starts, the CLI prints an
  `Active PoC plan (follow-up)` summary (target, ownership, scope, request
  limit, action and up to 10 planned steps) and then
  `Guard ok: starting active follow-up.` `--poc-follow list` stays read-only
  and needs no guard flags.

## Running

```console
$ python tests/fixtures/poc_server.py
fixture listening on http://127.0.0.1:<port>/

$ python main.py --poc http://127.0.0.1:<port>/ --poc-confirm-owned \
    --scope scope.txt --profile safe --max-requests 100
```

`--poc` takes the base URL only. Every active example in this guide needs
`--poc-confirm-owned --scope scope.txt`; add both flags when you copy a
snippet, together with any other flags shown. Dry-run mode needs neither.

| Flag | Effect |
|---|---|
| `--poc-confirm-owned` | confirm you own or have permission to test the target; required for active runs |
| `--scope FILE` | scope allowlist; required for active runs and must allow the target |
| `--max-requests N` | hard request cap for the whole run (active default 200, safety maximum 500) |
| `--max-pages N` | crawl ceiling |
| `--rate N` | requests per second |
| `--http-timeout S` | per-request timeout |
| `--no-crawl` | test the target URL and mapped routes only |
| `--poc-only a,b` | restrict the run to the listed module ids |
| `--poc-dry-run` | plan only: list the requests that would be sent, send nothing |
| `--list-poc` | print module ids and versions, then exit |

## Dry run

`--poc-dry-run` lists the requests a run would send without opening a socket.
Each line has the form `plan N  METHOD  URL`. The run opens no connection:

- no request, login page, login submit, soft-404 probe or crawler fetch is sent
- the OOB listener is not started; bootstrap and auto-login discovery requests
  are planned only (method and URL, never the body). Out-of-scope steps are
  skipped and the request limit caps the plan
- no artifact, report, state or HAR file is written, and state files are ignored
- no finding is reported, because no response was seen

A manual login URL still shows planned `GET` and `POST` requests. The request
body is never printed or stored in `planned_requests`, so a password in `--as-a`
does not appear in the output. A bare host is rejected in dry-run mode, because
resolving its scheme would itself send a probe; pass an absolute `http(s)://` URL.
Dry run is exempt from the active safety guard: it needs no ownership flag, no
scope file and no request limit.

Crawl links cannot be discovered without responses, so a dry run only plans the
target URL. Add `--from-spec`, `--from-scan` or `--from-har` to plan requests for
known routes and parameters. `--poc-dry-run` cannot be combined with
`--poc-follow`.

## Statuses

| Status | Meaning |
|---|---|
| `confirmed` | the response proves the behaviour; safe to file |
| `likely` | strong signal, one more step would settle it |
| `observed` | the surface exists, no proof of impact |
| `info` | context only |

Only `confirmed` and `likely` are worth reporting. `observed` is a lead.

## What the modules check

| Module | Question it answers | Ceiling |
|---|---|---|
| `poc.cms` | is a known CMS behind the target? | observed |
| `poc.wp_users` | does the REST API name accounts? | confirmed |
| `poc.wp_exposure` | are backups, logs or listings served? | confirmed |
| `poc.wp_register` | is self sign-up open? | likely |
| `poc.wp_xmlrpc` | does xmlrpc.php answer? | observed |
| `poc.wp_cve` | is the banner version inside a known range? | likely |
| `poc.exposure` | are `.git`, `.env`, dumps or backups served? | confirmed |
| `poc.headers` | are security headers and banner hygiene missing? | confirmed |
| `poc.cors` | is a foreign origin reflected with credentials? | confirmed |
| `poc.sqli` | does a true/false condition split the response? | confirmed |
| `poc.sqli_oob` | does the database call back out of band? | confirmed |
| `poc.lfi` | does a traversal payload return file content? | confirmed |
| `poc.redirect` | is the injected host followed? | confirmed |
| `poc.ssrf` | does the server fetch an internal target? | confirmed |
| `poc.methods` | which verbs does the server allow? | observed |
| `poc.jwt` | is `alg:none` accepted? | confirmed |
| `poc.jwtclaims` | are expiry, issuer and audience missing? | likely |
| `poc.cookies` | do session cookies carry Secure/HttpOnly/SameSite? | confirmed |
| `poc.csrf` | do forms post without a token? | likely |
| `poc.upload` | are extension and type tricks accepted? | likely |
| `poc.host_header` | is the Host header trusted for links? | likely |
| `poc.idor` | can account B read account A's object? | confirmed |
| `poc.authz` | who may read an endpoint at all? | likely |
| `poc.forced` | do admin, actuator or docs paths answer? | observed |
| `poc.verbs` | does another verb slip past a refused GET? | likely |
| `poc.cache` | is an unkeyed header reflected, is a page cacheable? | confirmed |
| `poc.hpp` | does a duplicated parameter or a JSON array change things? | observed |
| `poc.graphql` | is introspection open? | confirmed |
| `poc.ssti` | does `7*7` render as 49? | confirmed |
| `poc.crlf` | does an injected newline create a header? | confirmed |

The ceiling is what the module can reach on its own; a `likely` module needs
your judgement or a second step before it belongs in a ticket.

## CMS fingerprint

`poc.cms` runs before everything else and costs at most six requests: the target
page, then at most five signals (`wp-login.php`, `wp-json/`, `readme.html`,
Joomla's manifest, Drupal's `CHANGELOG.txt`, `user/login`). Two points are
needed before anything is written, so one coincidental marker does not redirect
the run, and a version banner alone is not enough.

It never claims a weakness. It records the platform, the version if one is
exposed, and the paths worth trying in `_cms` and `_cms_paths` for later modules
to read, then emits one `info` / `observed` finding so the report shows what the
rest of the run was aimed at.

## WordPress modules

Five modules read `_cms` and stay silent unless the fingerprint said WordPress
with a score of at least two. Four of them add at most seven requests between
them; the fifth makes none.

| Module | Request | Claim |
|---|---|---|
| `poc.wp_users` | `GET /wp-json/wp/v2/users` | author slugs, `confirmed` |
| `poc.wp_exposure` | four fixed paths | backup, log, listing, readme |
| `poc.wp_register` | `GET /wp-login.php?action=register` | self sign-up, `likely` |
| `poc.wp_xmlrpc` | `GET /xmlrpc.php` | endpoint live, `observed` |
| `poc.wp_cve` | none | banner version in a table range, `likely` |

Registration is judged on the form action, not the word "register", because
closed sites still say the word in their footer. XML-RPC is judged on the fixed
banner and stays `observed`: reachability does not prove which methods are
allowed, and no POST is sent.

The gate lives in `poc/wp_common.py`. When the fingerprint ran, the platform and
its score decide. When it did not - because `--poc-only` filtered `poc.cms` out -
a module still runs if it was named on the command line. Naming a module never
overrides a fingerprint that said something else, so `--poc-only poc.wp_users`
against a Joomla site still makes no requests.

### The version table

`data/wp_versions.json` ships with the repo, so no network call is made. Each
entry carries `introduced`, `fixed_in`, a CVE id and a note; a version matches
when it sits at or above `introduced` and below `fixed_in`.

Two things keep the module honest:

- the claim never exceeds `likely`, because a banner is not a patch level;
- the table's `updated` date is printed in the description and the evidence, so
  staleness is visible instead of implied.

The table is a sample, not an advisory feed. When it goes stale, add entries and
bump `updated`; the tests check the date format and that every range is
well-formed.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | run finished, no module errors |
| `1` | at least one module raised an error |
| `2` | setup failed: bad flag, unreadable scope, broken state file |
| `3` | `--fail-on` gate tripped |

## Reports and artifacts

Every run writes into `poc_out/<host>-<epoch>/`:

- `poc-report.md` always
- one file per payload, referenced from the finding as an artifact
- optional exports: `--poc-json`, `--poc-html`, `--poc-sarif`, `--poc-har`

`--poc-html` is a self-contained file for humans. `--poc-sarif` is SARIF 2.1.0
for code scanning. `--poc-har` is the raw traffic in HAR 1.2, for a browser
devtools import or a diff between runs.

## Evidence and retest status

Every finding carries a reproducible `curl` command, the raw request and the
raw response taken from the recorded exchange. With `--baseline FILE` each live
finding is marked `baru` (not in the baseline) or `masih ada` (already there),
and baseline entries that no longer appear are listed as `hilang`. The same
three statuses appear in the CLI summary, Markdown, HTML, JSON and SARIF output.
`--write-baseline` also stores compact metadata for each fingerprint, so a
resolved finding still renders a readable title and location. In the GUI,
`poc-retest.json` is kept in the artifact folder, so the next run for that host
compares against the previous run automatically.

## Baseline

A gate that fires on findings you already accepted gets switched off within a
week. Record them once, then gate only on what is new:

```console
$ python main.py --poc https://staging.example.com/ \
    --poc-confirm-owned --scope scope.txt --write-baseline poc-baseline.json
$ python main.py --poc https://staging.example.com/ \
    --poc-confirm-owned --scope scope.txt \
    --baseline poc-baseline.json --fail-on high
```

The file is sorted JSON keyed by finding fingerprint (module, title, URL,
parameter). Commit it and review the diff when it changes. A corrupt baseline
stops the run with code 2. Suppressed findings still appear in the report; only
the gate ignores them.

## Retries, budget and workers

`--retries` (default 2) repeats a GET/HEAD/OPTIONS on 429, 503 or a network
failure, honouring `Retry-After` up to 30 s. POST is never repeated. Retries are
not charged to the request budget.

Each module runs inside its own slice of the budget, a share of the total by
default, with a floor of 30 requests. Heavy SQL injection modules declare a
higher minimum (`poc.sqli_dump` 400, `poc.sqli_shell` 300, `poc.sqli_error` 200,
`poc.sqli` 120). A module that exceeds its slice ends with a budget note and the
run carries on. Pin the slice for every module with `--module-budget N` (also
available as the **Module budget** field in the PoC tab).

`--workers N` runs modules in parallel. Each worker carries its own slice, so
the isolation survives; findings are appended under a lock. Parallelism buys
speed, not coverage, and a target with a tight rate limit gains little.

## Soft-404 reference

Before any module runs, one path that cannot exist is requested and its
signature kept. Modules compare against it, so a target that answers 200 for
everything no longer looks fully exposed. `--no-soft404` skips the probe and the
comparison.

## From a spec

```console
$ python main.py --poc https://staging.example.com/ \
    --poc-confirm-owned --scope scope.txt \
    --from-spec openapi.json --spec-limit 100
```

Routes, parameters and their locations come from the document instead of a
crawl. OpenAPI 3 and Swagger 2 are both read; `servers[0].url` and `basePath`
are honoured, path templates become `1`, and `$ref` parameters are resolved.
JSON only — convert YAML first. `--spec-limit` caps the route count.

## From a capture

```console
$ python main.py --poc https://staging.example.com/ \
    --poc-confirm-owned --scope scope.txt \
    --from-har session.har --har-limit 100
```

A HAR exported from a browser after a manual walkthrough becomes the route list.
Duplicates collapse, fragments are dropped, and only request URLs are reused —
the run's own cookie jar is the one that counts. `--har-limit` caps the count.

A spec wins over a capture, and a capture wins over `--from-scan`. Anything
outside the scope is dropped before the first request, and an empty map falls
back to the crawler when crawling is allowed.

## From a scan report

```console
$ python main.py --poc https://staging.example.com/ \
    --poc-confirm-owned --scope scope.txt \
    --from-scan report.json --map-root ./src
```

Static findings are mapped to live URLs: the route enclosing the flagged line
plus its parameter. `--map-limit` caps the result (default 200). Scripts with
no route annotation (PHP, ASP, JSP) use their own path as the route. Pass
`--map-root` when the report's target directory no longer exists.

## Login

```console
$ python main.py --poc https://staging.example.com/ \
    --poc-confirm-owned --scope scope.txt \
    --login-url https://staging.example.com/login \
    --login-field user={user} --login-field pass={pass} \
    --as-a alice:secret --login-ok "Sign out"
```

`{user}` and `{pass}` are filled from `--as-a`. `--login-json` sends the form
as JSON instead of urlencoded. `--login-ok` and `--login-fail` are texts that
prove success or failure; without them the module decides from the cookie jar
and the final URL.

A failed account A login stops the run before any module executes. The failure
is recorded as an `auth` module error, so the process exits `1` and the reason
appears under `module error auth`. `--no-require-login` continues anyway, with
`Login A: failed` in the summary.

A failed account B login is never fatal. IDOR and the access matrix are skipped
and the rest of the run proceeds normally.

### Finding the form instead of naming it

```console
$ python main.py --poc https://staging.example.com/ \
    --poc-confirm-owned --scope scope.txt \
    --auto-login --as-a alice:secret
```

`--auto-login` drops `--login-url` and looks for the form itself, in three
stages with separate ceilings: the target page, then at most two pages behind
login-ish links, then at most three conventional paths (`login`, `signin`,
`sign-in`, `masuk`, `admin`, `wp-login.php`). Six fetches at most. The target
page wins over a link, a link wins over a guessed path, and nothing is fetched
twice. Links whose href or text say register, logout, forgot or reset are
skipped. Discovery, login submit and gate requests pass the scope check and
count against `--max-requests`; in dry-run mode the landing page and up to
three guess paths appear as planned requests, with out-of-scope steps skipped
and the plan stopping at the limit.

Guessing exists because plenty of sites keep the form on a path nothing links
to. It is still a guess: a site that renames the path, or hides the form behind
a JavaScript router, stays invisible and `--login-url` remains the answer.

A form is accepted only when all of this holds:

- exactly one field of type `password`, with a name
- an action on the same origin (a missing action means the page itself)
- a user field derivable from the markup just before the password box

Anything fuzzier is rejected and the run continues without a session. Two
submit quirks are handled without JavaScript: a CSRF token published as a meta
tag is lifted into the matching hidden field, and a field whose name looks like
a captcha (`captcha`, `kode`, `code`, `security`, `verifikasi`, `val`) or a
captcha image on the form marks the form as manual. The captcha value is left
empty, so the submit usually fails at the server and the session stays
unproven.

`--auto-login` needs an account, otherwise there is nothing to submit: it
refuses to start without `--as-a` or a store entry that carries a user.
`--login-json` does not apply, because a discovered form is always urlencoded.

`--login-url` beats discovery. With both given, the manual URL is used and
discovery is never attempted.

The summary reports which one was used:

```text
Login source: manual
Login source: discovered
```

The same value lands in the JSON report as `login_source`, so a session that
came from a guess is distinguishable from one that was configured.

## Two accounts

```console
$ python main.py --poc https://staging.example.com/ \
    --poc-confirm-owned --scope scope.txt \
    --login-url https://staging.example.com/login \
    --as-a alice:secret --as-b bob:secret --idor-limit 30
```

Account B runs in a second client with its own cookie jar. `poc.idor` replays
A's object URLs with B and reports `confirmed` when B gets a 2xx body that is
not the login page. `poc.authz` does the broader sweep: it flags endpoints that
refuse A while serving B, and endpoints both can read with different bodies.
`--idor-limit` caps how many resources are compared.

## Out-of-band listener

```console
$ python main.py --poc https://staging.example.com/ \
    --poc-confirm-owned --scope scope.txt --oob \
    --oob-advertise 203.0.113.10 --oob-port 8899
```

The listener answers on `/_hits?token=` and starts a thread that waits up to
`--oob-timeout` seconds for a callback. Any hit promotes a blind finding to
`confirmed`. Use `--oob-advertise` whenever the target cannot reach
`127.0.0.1`. `--collab` points at an external collector instead and implies OOB.

The listener is local only. Open the port in your firewall if the target sits
on another machine.

## Resume and cache

```console
$ python main.py --poc https://staging.example.com/ \
    --poc-confirm-owned --scope scope.txt --resume run.json
```

Completed modules are skipped, their responses are reused for `--cache-ttl`
seconds (default 300). `--no-cache` ignores the cache, `--force` accepts a
state file recorded against a different target. State is written atomically
after every module, so an interrupted run is resumable.

## CI gate

```console
$ python main.py --poc https://staging.example.com/ \
    --poc-confirm-owned --profile normal \
    --scope scope.txt --baseline poc-baseline.json \
    --fail-on high --poc-sarif poc.sarif
$ echo $?
3
```

The gate only trips on `confirmed` findings at or above the named severity that
are absent from the baseline. `--fail-on none` never trips. Windows equivalent:

```bat
python main.py --poc %TARGET% --poc-confirm-owned --scope scope.txt --fail-on high --poc-sarif poc.sarif
if errorlevel 3 goto blocked
```

GitHub Actions:

```yaml
- run: python main.py --poc ${{ vars.TARGET }} --poc-confirm-owned --scope scope.txt --fail-on high --poc-sarif poc.sarif
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: poc.sarif
```

## GUI

The PoC tab mirrors the flags above and adds a Requests pane:

- the `Dry run` checkbox plans the run without sending anything; the Requests
  pane lists every planned request as `dry-run`, selecting one shows its request
  headers without the body, and `Replay` is disabled until a real run
- planned dry-run requests are never sent and no artifacts are written
- for an active run, tick `I confirm I own or may test this target`, fill
  `Scope file`, and set `Max req` (empty means 200, maximum 500). The guard
  refuses a missing checkbox, missing or non-matching scope file, or a limit
  outside 1-500 with an error dialog and sends nothing
- when the guard passes, a dry-run plan summary opens in a `Confirm active PoC`
  dialog. OK starts the active run; Cancel stops before any request is sent and
  keeps the previous results. The summary includes bootstrap and auto-login
  steps and the `Login/bootstrap` line
- bootstrap and auto-login traffic in an active GUI run uses the same scope and
  `Max req` limit: out-of-scope URLs and redirects are refused, every in-scope
  browser request (including subresources) counts toward the limit, and
  out-of-scope subresources are blocked without spending budget. When the limit
  is reached, later subresources are aborted and the log shows `bootstrap
  request limit reached`. If the browser route cannot be installed, warm-up
  falls back to one counted navigation, or skips `goto` when the budget is
  empty. The leftover budget after bootstrap becomes the module request limit

- `Auto` next to the login fields replaces the Login URL box; it still needs
  account A, and the manual URL wins if both are filled
- the Requests pane lists every exchange; selecting one shows headers and body
- `Replay` refetches the selected finding or request with a fresh single-request
  client, so a payload can be tuned without rerunning a module. It applies the
  active guard first: tick the ownership checkbox, fill `Scope file` and set a
  valid `Max req`. The selected URL must be allowed by the scope, and a
  `Confirm replay` dialog shows the `Active PoC plan (replay)` summary before
  the one request is sent; Cancel sends nothing
- `Tindak lanjut sqlmap` (and `Otomatis`, picker, `Dump`) uses the same guard
  fields. The follow-up URL must be allowed by the scope, the request limit
  caps the sqlmap steps, and a `Confirm sqlmap follow-up` dialog shows the
  `Active PoC plan (follow-up)` summary before sqlmap runs; Cancel sends
  nothing
- `Open artifacts` and `Export JSON` act on the finished run
- the status line reports `login via manual` or `login via discovered`
- stored bodies are trimmed to 8 KB and the pane keeps the newest 1500 rows,
  so a long crawl stays responsive
