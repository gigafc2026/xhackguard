# PoC mode

Static findings are leads. PoC mode turns a lead into evidence by sending
requests to a target you own.

## Safety contract

- GET/HEAD/OPTIONS by default; POST/PUT/DELETE only with `--state-changing`.
- Every URL is checked against the scope before a socket is opened.
- Rate, budget and crawl depth come from a profile; explicit flags override it.
- Redirects are not followed unless asked; the crawl stays in scope.
- Every request and response is recorded and written to the artifact folder.
- Markers use the reserved domain `xhackguard.invalid`.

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

`--scope scope.txt` blocks everything else and the file is authoritative: list
the target host yourself. Blocked URLs cost no budget and are counted in the
report. Without a scope file only the target host is reachable, even with
`--allow-external`.

A path rule without a trailing wildcard is a prefix rule: `shop.example.com/cart`
allows `/cart` and `/cart/1`.

## Resume

```cmd
python poc_cli.py https://staging.example.com --resume run1.json
```

The state file records finished modules, their findings and a bounded response
cache. A second run skips finished modules and reuses cached GET bodies
(`--cache-ttl`, default 300s; `--no-cache` disables). State is bound to the
target; `--force` reuses it elsewhere. A state file can contain authenticated
HTML - treat it like a report.

## From a static scan

```cmd
python main.py --scan ./src --json scan.json
python poc_cli.py https://staging.example.com --from-scan scan.json --profile safe
```

Each flagged line is opened, the enclosing route and the request parameter are
extracted, and a concrete URL is built (`/item/<id>` becomes `/item/1?ref=`).
The crawl is skipped while the map is non-empty, so only flagged endpoints are
requested. `--map-root` overrides the source root, `--map-limit` caps the map.

Mapping understands Flask, Django, Express, Laravel, Spring, Rails and ASP.NET
routes, and PHP `$_GET`-style plus Python/Node/Java/C#/Go/Ruby parameter reads.
A finding without a route or without a parameter is skipped and counted in the
log - that number is a quality signal for the static side.

## Authenticated targets

```cmd
python poc_cli.py https://staging.example.com \
  --login-url https://staging.example.com/login \
  --login-field "username={user}" --login-field "password={pass}" \
  --login-ok "Sign out" --as-a alice:secret --as-b bob:secret
```

Hidden fields such as CSRF tokens are read from the form and submitted with the
credentials. `--login-ok` / `--login-fail` give an explicit success signal; when
omitted, a new cookie or a redirect away from the login URL is treated as
success. A failed account A aborts the run unless `--no-require-login` is set.

With `--as-b`, `poc.idor` requests each resource as A and as B. Same identifier,
different body, both 200, means horizontal access. A 401/403 for B is treated as
correctly protected and produces no finding.

`--login-json` sends the credentials as a JSON object instead of a form.

## Run

```cmd
python poc_cli.py https://staging.example.com --profile safe
python poc_cli.py https://staging.example.com --scope scope.txt --resume run1.json
python poc_cli.py https://staging.example.com --state-changing --poc-out out/
python poc_cli.py https://api.example.com --header "Authorization: Bearer eyJ..."
python poc_cli.py https://example.com --collab https://abc.oastify.com
python poc_cli.py --list-poc
```

## Modules

| id | proves |
|---|---|
| poc.exposure | readable .git/.env/dumps/backups |
| poc.headers | missing headers, cookie flags, banners |
| poc.cors | origin reflection with credentials |
| poc.xss | reflected marker survives unencoded |
| poc.sqli | boolean true/false differential |
| poc.lfi | traversal returns /etc/passwd or win.ini |
| poc.redirect | Location points at foreign host |
| poc.ssrf | absolute URL accepted, collaborator hit |
| poc.methods | Allow lists PUT/DELETE/TRACE |
| poc.jwt | alg:none token replayed |
| poc.csrf | POST form without token |
| poc.upload | multipart form reachable |
| poc.hostheader | Host reflected into HTML |
| poc.idor | same resource readable by a second account |

## Status labels

`confirmed` - reproduced with a differential or a unique marker. `likely` -
strong signal, one manual step left. `observed` - condition seen. `info` -
context. Only `confirmed` should be quoted as a vulnerability.

## Artifacts

Each finding writes curl, shell, HTML or token files under
`poc_out/<host>-<ts>/<module>/`, plus `index.md` and `poc-report.md`.

## CI gate

```cmd
python poc_cli.py https://staging.example.com \
  --profile safe --scope scope.txt \
  --poc-sarif poc.sarif --poc-html poc.html --fail-on high
```

Exit codes: `0` clean, `1` a module errored, `2` setup problem, `3` the gate
tripped. `--fail-on` only counts `confirmed` findings, so `likely` leads never
break a build. Upload `poc.sarif` to GitHub code scanning with
`github/codeql-action/upload-sarif`; the rule ids are the module ids.

## Regression corpus

`tests/fixtures/safe_server.py` is a deliberately correct server: full headers,
cookie flags, escaped output, restricted redirects, no exposure files, CSRF
token present. `tests/test_clean_server.py` asserts it yields zero `confirmed`
and zero `high` findings. Add a module without a clean case and this test is
where the false positive surfaces.

```cmd
python tests\test_clean_server.py
```

## Limits

- Single-level crawl, no JavaScript rendering, no form submission except when a
  module explicitly does it.
- Login is a single form submit, not a full SSO/OAuth flow.
- Blind SSRF, stored XSS, race conditions and business logic still need a human.
