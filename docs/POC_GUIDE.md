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
