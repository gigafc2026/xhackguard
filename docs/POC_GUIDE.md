# PoC mode

Static findings are leads. PoC mode turns a lead into evidence by sending
requests to a target you own.

## Safety contract

- GET/HEAD/OPTIONS by default; POST only with `--state-changing`.
- 4 requests/second, 400 request ceiling, 10s timeout - all adjustable.
- Redirects are not followed unless `--follow-redirects`; the crawl stays on
  the origin unless `--allow-external`.
- Every request and response is recorded and written to the artifact folder.
- Markers use the reserved domain `xhackguard.invalid`, so no third party sees
  traffic unless you pass `--collab`.

## Run

```cmd
python poc_cli.py https://staging.example.com
python poc_cli.py https://staging.example.com --state-changing --cookie "sid=..." --poc-out out/
python poc_cli.py https://api.example.com --header "Authorization: Bearer eyJ..." --jwt eyJ...
python poc_cli.py https://example.com --collab https://abc.oastify.com
python poc_cli.py --list-poc